/*
 * ReimsGraphics (OpenVmmRgfx port): the reims-graphics device's control-ring core for the OpenVMM guest.
 *
 * The reims-vgpu guest kext splits the device between ReimsGraphics (the framebuffer, which owns BAR0, the rings, the
 * interrupt and every control-ring post) and RgfxAccelerator (the Metal accelerator, which posts its lifecycle
 * messages through the framebuffer). UniXNU's NativeLegacyDisplay is our display, so this port keeps only the device
 * core the accelerator calls, with the same class name and method names as the kext's ReimsGraphics so the ported
 * accelerator sources compile unchanged: registers and BAR2, MSI-X vector 0, ring 0's submit and completion rings,
 * the reset and feature negotiation, lifecycle/deferred/shared-pipeline/release answer handling, and the display 0
 * scanout setup (GET_DISPLAYS, SET_VBLANK, SET_SCANOUT) our probe used to do.
 *
 * Based on steelbrain/reims-vgpu guest/kext/src/ReimsGraphics.{hpp,cpp} (master 2924cec); see docs/graphics-kext/
 * design.md.
 */
#ifndef REIMS_GRAPHICS_HPP_
#define REIMS_GRAPHICS_HPP_

#include <IOKit/IOCommandGate.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOFilterInterruptEventSource.h>
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <kern/clock.h>
#include <kern/thread_call.h>

#include "RgfxAnswerLook.hpp"
#include "RgfxAnswerWait.hpp"
#include "RgfxFeatures.hpp"
#include "RgfxLifecycleAnswers.hpp"
#include "RgfxCompletionArm.hpp"
#include "RgfxDeferredAnswers.hpp"
#include "RgfxKickGate.hpp"
#include "RgfxPassWanted.hpp"
#include "RgfxRingRoom.hpp"
#include "RgfxSharedPipelines.hpp"
#include "RgfxVectorCounts.hpp"
#include "reims_graphics_wire.h"

// The IOReturn of a wait for the host's answer that ended as `end` (RgfxAnswerWait.hpp).
inline IOReturn rgfxWaitReturn(RgfxWaitEnd end)
{
	return end == kRgfxWaitAnswered  ? kIOReturnSuccess
	       : end == kRgfxWaitTimedOut ? kIOReturnTimeout
	       : end == kRgfxWaitAborted  ? kIOReturnAborted
	                                  : kIOReturnNotReady;
}

class RgfxAccelerator;
class RgfxTrackpadDevice;

class ReimsGraphics : public IOService {
	OSDeclareDefaultStructors(ReimsGraphics)

public:
	bool start(IOService *provider) override;
	bool willTerminate(IOService *provider, IOOptionBits options) override;
	void stop(IOService *provider) override;
	void free() override;

	// ---- the interface RgfxAccelerator* calls (same signatures as the kext's ReimsGraphics) ----
	bool hasStarted() const { return __atomic_load_n(&started, __ATOMIC_ACQUIRE); }
	bool isHead() const { return false; }
	UInt32 drivenDisplays() const { return displayCount; }
	bool answers() const { return __atomic_load_n(&ready, __ATOMIC_ACQUIRE); }
	ReimsGraphics *copyDisplay(UInt32 display);
	void nameAccelerator(const char *path);
	// PRESENT_SURFACE: the host shows the device texture it made over `surface` in place of the scanout until the next present.
	bool presentSurface(OSObject *surface);
#if defined(__arm64e__)
	static void windowServerOpened(int pid);
#endif

	typedef void (*QueueInterruptHook)(OSObject *target);
	void setQueueInterrupt(OSObject *target, QueueInterruptHook hook, QueueInterruptHook filter);

	typedef bool (*ReleaseAnswerHook)(OSObject *target, UInt64 seqno, UInt32 status);
	void setReleaseAnswer(OSObject *target, ReleaseAnswerHook hook);
	IOReturn postReleases(const RgfxBlockRelease *releases, UInt32 count,
	                      UInt64 *const *waiterSeqnos, UInt32 *posted);
	IOReturn postRun(UInt32 type, const void *messages, UInt32 size, UInt32 count,
	                 UInt64 *const *waiterSeqnos, UInt32 *posted);
	UInt32 memoryRoom() const;
	IOReturn postAnswered(UInt32 type, const void *message, UInt32 size, UInt64 *waiterSeqno);

	static constexpr UInt32 kLifecycleMessageMax = RGFX_CONTROL_RING_DATA_SIZE / 2;
	static constexpr UInt32 kLifecycleReplyMax = 128;
	static constexpr UInt32 kLifecycleNoDeadline = kRgfxWaitNoDeadline;
	static constexpr UInt32 kLifecycleUntilAnswered = kRgfxWaitUntilAnswered;
	IOReturn postLifecycle(UInt32 type, const void *message, UInt32 size, UInt32 replyType,
	                       void *reply, UInt32 replyCapacity, UInt32 *replyLength, UInt64 *seqno,
	                       UInt32 timeoutMs);

	IOReturn postDeferred(UInt32 context, UInt32 type, const void *message, UInt32 size,
	                      UInt64 *seqno, const UInt8 *key = nullptr);
	IOReturn takeDeferred(UInt32 context, UInt64 waitFor, UInt32 timeoutMs, UInt8 *out,
	                      UInt32 capacity, UInt32 *length, UInt32 *count);
	void dropDeferred(UInt32 context);
	bool findSharedPipeline(const UInt8 *key, UInt64 seqno, UInt64 objId,
	                        RgfxPipelineReflection *out);
	void learnSharedPipeline(const UInt8 *reply, UInt32 length);
	void forgetDeferred(UInt64 seqno);

	// The device's BAR 2 descriptor, retained for the caller (the accelerator's spans map from it).
	IODeviceMemory *copyRegion() const;
	IODeviceMemory *copyWriteCombinedRegion() const { return nullptr; }
	IODeviceMemory *copyScanouts() const { return nullptr; }
	UInt64 getRegionSize() const { return regionSize; }
	IOPhysicalAddress regionPhysical() const { return regionPhys; }

private:
	// A thread waiting in command() for a display-control message's answer (a COMPLETE or a DISPLAYS), matched by seqno.
	struct ControlWaiter {
		UInt64 seqno;
		UInt32 status;
		bool waiting;
		bool done;
	};
	static constexpr UInt32 kControlWaiters = 8;

	struct LifecycleWaiter {
		UInt64 seqno;
		UInt32 replyType;
		UInt32 length;
		bool done;
		UInt8 reply[kLifecycleReplyMax];
	};
	static constexpr UInt32 kLifecycleWaiters = kRgfxLifecycleWaiters;

	static constexpr UInt32 kDeferredAnswers = 256;
	static constexpr UInt32 kDeferredPerContext = 64;
	typedef RgfxDeferredAnswers<kDeferredAnswers, kDeferredPerContext, kLifecycleReplyMax>
	    DeferredAnswers;
	typedef RgfxSharedPipelines<256, 8> SharedPipelines;

	UInt32 readRegister(UInt32 offset) const;
	void writeRegister(UInt32 offset, UInt32 value);
	volatile UInt8 *ring(UInt32 offset) const;
	bool tryPost(UInt32 type, const void *message, UInt32 size, UInt64 *seqno,
	             UInt64 *waiterSeqno = nullptr);
	IOReturn post(UInt32 type, const void *message, UInt32 size, UInt64 *seqno = nullptr,
	              UInt64 *waiterSeqno = nullptr);
	bool writeLocked(UInt32 type, const void *message, UInt32 size, UInt64 *seqno,
	                 UInt64 *waiterSeqno);
	bool publishLocked();
	void ringControl();
	IOReturn command(UInt32 type, const void *message, UInt32 size);
	void kickWorkLoop();
	UInt64 roomMark() const;
	void askForRoom();
	bool waitForRoom(UInt64 mark, uint64_t deadline);

	static void serviceAction(OSObject *owner, IOInterruptEventSource *sender, int count);
	static bool filterAction(OSObject *owner, IOFilterInterruptEventSource *sender);
	void service();
	void takeCompletions();
	static IOReturn takeAction(OSObject *owner, void *waiter, void *, void *, void *);
	void lookForAnswer(const LifecycleWaiter *w);
	void drainEvents(UInt64 end);
	void handleEvent(UInt32 type, UInt64 seqno, const volatile UInt8 *payload, UInt32 size);
	void answer(UInt64 seqno, UInt32 status);
	bool answerLifecycle(UInt32 type, UInt64 seqno, const volatile UInt8 *payload, UInt32 size);

	// Display 0's control messages (GET_DISPLAYS, SET_VBLANK, SET_SCANOUT), as OpenVmmPcie's probe sent them.
	bool setupDisplay();
	IOReturn setupScanout();

	// The guest's trackpad (RgfxTrackpadDevice), made once the host has a touchpad's fingers for it
	// (RGFX_EVT_TOUCHES), and the SCROLL_DEVICES that tells the host it can take them.
	void pointerTouches(const volatile UInt8 *payload, UInt32 size);
	void nameScrollDevices(bool trackpad);
	static void makeTrackpad(thread_call_param_t framebuffer, thread_call_param_t);
	void stopPointerDevice();

	void endAnswers();
	void quiesce();
	void teardown();
	void releaseMappings();

	IOPCIDevice *pci = nullptr;
	IOMemoryMap *registerMap = nullptr;
	volatile UInt8 *registers = nullptr;
	IODeviceMemory *region = nullptr;
	UInt64 regionSize = 0;
	IOPhysicalAddress regionPhys = 0;
	IOMemoryMap *ringMap = nullptr;
	volatile UInt8 *rings = nullptr;
	IOMemoryMap *scanoutMap = nullptr;
	volatile UInt8 *pixels = nullptr;
	UInt32 scanoutMapBytes = 0;
	IOWorkLoop *workLoop = nullptr;
	IOInterruptEventSource *msix = nullptr;
	IOInterruptEventSource *kick = nullptr;
	RgfxKickGate kickGate = {};
	IOCommandGate *lookGate = nullptr;

	RgfxTrackpadDevice *trackpadDevice = nullptr;
	thread_call_t trackpadCall = nullptr;
	bool trackpadAsked = false;
	bool trackpadTold = false;
	UInt32 trackpadTries = 0;

	IOSimpleLock *submitLock = nullptr;
	UInt64 produced = 0;
	UInt64 nextSeqno = 0;

	UInt64 consumed = 0;
	UInt64 armedAt = kRgfxNotArmed;
	UInt64 eventsTaken = 0;

	RgfxRingRoom room = {};
	RgfxPassWords passWords = {};
	RgfxRingRoomStats roomStats = {};
	UInt64 roomRecords = 0;

	IOLock *stateLock = nullptr;
	IOSimpleLock *interruptLock = nullptr;
	IOSimpleLock *queueFilterLock = nullptr;
	ControlWaiter *controlWaiters = nullptr;
	LifecycleWaiter *lifecycleWaiters = nullptr;
	DeferredAnswers *deferredAnswers = nullptr;
	SharedPipelines *sharedPipelines = nullptr;

	OSObject *queueTarget = nullptr;
	QueueInterruptHook queueHook = nullptr;
	OSObject *queueFilterTarget = nullptr;
	QueueInterruptHook queueFilter = nullptr;
	OSObject *releaseTarget = nullptr;
	ReleaseAnswerHook releaseHook = nullptr;

	volatile bool ready = false;
	volatile bool started = false;
	bool taken = false;

	// Display 0's listing, as the DISPLAYS answer gives it.
	bool haveDisplay = false;
	UInt32 displayId = 0;
	UInt32 displayCount = 1;
	UInt32 modeCount = 0;
	UInt32 firstWidth = 0, firstHeight = 0, firstRefreshMhz = 0;
	bool displayScaleTaken = false;
	UInt32 scanoutStatus = 0xffffffff;
	UInt64 scanoutSeqno = 0;
	UInt64 vblankSeqno = 0;
	UInt32 vblankStatus = 0xffffffff;
	UInt64 vblanks = 0;

	char acceleratorName[512] = {};
};

#endif // REIMS_GRAPHICS_HPP_
