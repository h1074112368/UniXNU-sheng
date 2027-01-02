/*
 * ReimsGraphics (OpenVmmRgfx port): the control-ring core of the reims-graphics device for the OpenVMM guest.
 * See ReimsGraphics.hpp. The control-ring, answer-handling and start-up code follows steelbrain/reims-vgpu's
 * ReimsGraphics.cpp (master 2924cec) with the display framebuffer replaced by our IOService core and the display 0
 * setup of OpenVmmPcie.cpp's probe.
 */
#include "ReimsGraphics.hpp"

#include "RgfxTrackpad.hpp"

#include "RgfxAnswerLook.hpp"
#include "RgfxControlRing.hpp"
#include "RgfxLifecycleAnswers.hpp"
#include "RgfxRegionMapping.hpp"
#include "RgfxIOSurfaceKPI.hpp"
#include "RgfxSubmitGate.hpp"
#include "RgfxUserClientABI.hpp"

#include <pexpert/pexpert.h>

uint32_t rgfxSurfaceLocksWaiting();
void rgfxSurfaceLocksStopped();
void rgfxSharedTexturesStopped();

#define super IOService
OSDefineMetaClassAndStructors(ReimsGraphics, IOService);

extern "C" int PE_current_console(PE_Video *info);

namespace {

constexpr UInt32 kRingBytes = RGFX_CONTROL_RING_DATA_SIZE;
constexpr UInt32 kRingMask = kRingBytes - 1;
constexpr UInt32 kHeaderBytes = sizeof(RgfxMsgHeader);
constexpr UInt32 kMsgAlign = 8;

constexpr UInt32 kRingProducer = __builtin_offsetof(RgfxRingHeader, producer);
constexpr UInt32 kRingConsumer = __builtin_offsetof(RgfxRingHeader, consumer);
constexpr UInt32 kRingConsumerIdle = __builtin_offsetof(RgfxRingHeader, consumer_idle);
constexpr UInt32 kRingMemoryRoom = __builtin_offsetof(RgfxRingHeader, memory_room);
constexpr UInt32 kRingProducerWaiting = __builtin_offsetof(RgfxRingHeader, producer_waiting);
constexpr UInt32 kRingArmed = __builtin_offsetof(RgfxRingHeader, armed);

constexpr UInt32 kPostTimeoutMs = 5000;
constexpr UInt32 kAnswerTimeoutMs = 5000;

constexpr UInt32 kStatusUnreadable = 0xffffffff;

// The scanout test pattern's size, as OpenVmmPcie's probe drew it when the console is not the reims scanout.
constexpr UInt32 kScanoutWidth = 1024, kScanoutHeight = 768;
constexpr IOPhysicalLength kScanoutMapBytes = 1024 * 768 * 4;

inline UInt64 load64(const volatile UInt8 *p)
{
	return __atomic_load_n(reinterpret_cast<const volatile UInt64 *>(p), __ATOMIC_ACQUIRE);
}
inline void store64(volatile UInt8 *p, UInt64 value)
{
	__atomic_store_n(reinterpret_cast<volatile UInt64 *>(p), value, __ATOMIC_RELEASE);
}
inline UInt32 load32(const volatile UInt8 *p)
{
	return __atomic_load_n(reinterpret_cast<const volatile UInt32 *>(p), __ATOMIC_ACQUIRE);
}
inline void store32(volatile UInt8 *p, UInt32 value)
{
	__atomic_store_n(reinterpret_cast<volatile UInt32 *>(p), value, __ATOMIC_RELEASE);
}
inline void fullFence()
{
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
}
inline UInt32 field32(const volatile UInt8 *payload, UInt32 offset)
{
	return *reinterpret_cast<const volatile UInt32 *>(payload + offset);
}

extern "C" void openvmm_hid_post_key(uint32_t usage_page, uint32_t usage, uint32_t down);
extern "C" void openvmm_hid_post_pointer(int32_t x, int32_t y, uint32_t mode_width, uint32_t mode_height,
                                         uint32_t buttons);
extern "C" void openvmm_hid_post_wheel(int32_t notches_up, int32_t notches_left, int32_t fine_up,
                                       int32_t fine_left);
extern "C" void openvmm_hid_post_touch(const int32_t *xs, const int32_t *ys, const uint32_t *ids,
                                       uint32_t count, uint32_t mode_width, uint32_t mode_height);
// Bit per input event kind whose first arrival is logged, so a serial log shows the wire path lives.
volatile uint32_t rgfxInputLogged = 0;

struct ControlWords {
	volatile UInt8 *rings;
	void data(UInt32 at, UInt64 word, bool) { *reinterpret_cast<volatile UInt64 *>(rings + at) = word; }
	void storeFence() { rgfxStoreFence(); }
	void publish(UInt64 count) { store64(rings + RGFX_CONTROL_SUBMIT_OFFSET + kRingProducer, count); }
	void fullFence() { ::fullFence(); }
	UInt32 consumerIdle() { return load32(rings + RGFX_CONTROL_SUBMIT_OFFSET + kRingConsumerIdle); }
};

// The features the accelerator and this core carry out (DRIVER_FEATURES_LO/HI), of the host's offer: RgfxFeatures.hpp's
// kRgfxCarriedFeatures (the 4 KiB-page set; RGFX_GUEST_ARM64 is 0) less the ones this core would have to service itself:
// DISPLAY_POWER (no display power management), GUEST_TIMES (no vblank clock stamping), and the VideoToolbox bits.
constexpr uint64_t kCarriedFeatures =
    (kRgfxCarriedFeatures & ~static_cast<uint64_t>(RGFX_FEATURE_DISPLAY_POWER | RGFX_FEATURE_GUEST_TIMES |
                                                   RGFX_FEATURE_VT_MESSAGES | RGFX_FEATURE_VT_RING));

// DRIVER_FEATURES_EXT (bits 64 to 95): what the accelerator's Features answer and message paths use; no display rate,
// stop request or BAR 5 display connect.
constexpr uint32_t kCarriedExt = RGFX_FEATURE_EXT_SURFACE_HOLD | RGFX_FEATURE_EXT_QUEUE_COUNT |
                                 RGFX_FEATURE_EXT_TEXTURE_CREATOR | RGFX_FEATURE_EXT_RESUMED |
                                 RGFX_FEATURE_EXT_MANAGED_PLACE | RGFX_FEATURE_EXT_MANAGED_OWN_COPY |
                                 RGFX_FEATURE_EXT_COMMAND_BUFFER_PIECES | RGFX_FEATURE_EXT_INPUT_KEY |
                                 RGFX_FEATURE_EXT_INPUT_POINTER | RGFX_FEATURE_EXT_INPUT_WHEEL |
                                 RGFX_FEATURE_EXT_INPUT_TOUCHSCREEN;

} // namespace

RgfxVectorCounts gRgfxVectorCounts = {};

// MARK: - Registers and the control rings

UInt32 ReimsGraphics::readRegister(UInt32 offset) const
{
	return rgfxRegisterRead32(registers + offset);
}

void ReimsGraphics::writeRegister(UInt32 offset, UInt32 value)
{
	rgfxRegisterWriteBarrier();
	rgfxRegisterWrite32(registers + offset, value);
}

volatile UInt8 *ReimsGraphics::ring(UInt32 offset) const
{
	return rings + offset;
}

bool ReimsGraphics::tryPost(UInt32 type, const void *message, UInt32 size, UInt64 *seqno, UInt64 *waiterSeqno)
{
	if (size < kHeaderBytes || size % kMsgAlign || size > kLifecycleMessageMax || !ready)
		return false;
	IOSimpleLockLock(submitLock);
	const bool written = writeLocked(type, message, size, seqno, waiterSeqno);
	const bool bell = written && publishLocked();
	IOSimpleLockUnlock(submitLock);
	if (bell)
		ringControl();
	return written;
}

bool ReimsGraphics::writeLocked(UInt32 type, const void *message, UInt32 size, UInt64 *seqno, UInt64 *waiterSeqno)
{
	volatile UInt8 *header = ring(RGFX_CONTROL_SUBMIT_OFFSET);
	ControlWords words = {rings};
	UInt64 used = produced - load64(header + kRingConsumer);
	UInt32 offset = static_cast<UInt32>(produced) & kRingMask;
	UInt32 tail = kRingBytes - offset;
	UInt32 pad = tail < size ? tail : 0;
	if (used > kRingBytes || kRingBytes - used < static_cast<UInt64>(pad) + size)
		return false;
	if (pad) {
		// A message never wraps: type 0 pads to the ring's end. When 8 bytes are left, they hold its type and size alone.
		const UInt32 padHeader[4] = {RGFX_MSG_PAD, pad, 0, 0};
		rgfxControlWrite(words, offset, padHeader, pad >= kHeaderBytes ? 16 : 8);
		produced += pad;
		offset = 0;
	}
	UInt64 s = nextSeqno++;
	if (waiterSeqno)
		__atomic_store_n(waiterSeqno, s, __ATOMIC_RELEASE);
	const RgfxMsgHeader h = {type, size, s};
	rgfxControlWrite(words, offset, &h, kHeaderBytes);
	rgfxControlWrite(words, offset + kHeaderBytes, static_cast<const UInt8 *>(message) + kHeaderBytes, size - kHeaderBytes);
	produced += size;
	if (seqno)
		*seqno = s;
	return true;
}

bool ReimsGraphics::publishLocked()
{
	ControlWords words = {rings};
	return rgfxControlPublishWantsBell(words, produced);
}

void ReimsGraphics::ringControl()
{
	writeRegister(RGFX_REG_DOORBELL, RGFX_CONTROL_RING_ID);
}

UInt64 ReimsGraphics::roomMark() const
{
	return rgfxRingRoomMark(room);
}

void ReimsGraphics::askForRoom()
{
	store32(ring(RGFX_CONTROL_SUBMIT_OFFSET) + kRingProducerWaiting, 1);
	fullFence();
}

bool ReimsGraphics::waitForRoom(UInt64 mark, uint64_t deadline)
{
	uint64_t backstop = 0;
	nanoseconds_to_absolutetime(uint64_t{kRgfxRingRoomBackstopUs} * 1000, &backstop);
	rgfxRingRoomWait(room);
	IOLockLock(stateLock);
	if (ready && rgfxRingRoomSleeps(room, mark)) {
		const uint64_t from = mach_absolute_time();
		const wait_result_t r =
		    IOLockSleepDeadline(stateLock, &room, rgfxRingRoomSleepUntil(from, backstop, deadline), THREAD_UNINT);
		uint64_t ns = 0, nowNs = 0;
		const uint64_t to = mach_absolute_time();
		absolutetime_to_nanoseconds(to - from, &ns);
		absolutetime_to_nanoseconds(to, &nowNs);
		rgfxRingRoomNote(roomStats, ns, r == THREAD_AWAKENED, nowNs, 60000ull * 1000000ull);
	}
	IOLockUnlock(stateLock);
	rgfxRingRoomDone(room);
	return ready && mach_absolute_time() < deadline;
}

IOReturn ReimsGraphics::post(UInt32 type, const void *message, UInt32 size, UInt64 *seqno, UInt64 *waiterSeqno)
{
	if (size < kHeaderBytes || size % kMsgAlign || size > kLifecycleMessageMax)
		return kIOReturnBadArgument;
	uint64_t deadline = 0;
	clock_interval_to_deadline(kPostTimeoutMs, kMillisecondScale, &deadline);
	if (rgfxRingRoomPost([&] { return roomMark(); }, [&] { return tryPost(type, message, size, seqno, waiterSeqno); },
	                     [&] {
		                     if (!ready)
			                     return false;
		                     askForRoom();
		                     return true;
	                     },
	                     [&](UInt64 mark) { return waitForRoom(mark, deadline); }))
		return kIOReturnSuccess;
	if (!ready)
		return kIOReturnNotReady;
	IOLog("ReimsGraphics: command %u: the control ring stayed full\n", type);
	return kIOReturnTimeout;
}

IOReturn ReimsGraphics::command(UInt32 type, const void *message, UInt32 size)
{
	uint64_t deadline = 0;
	clock_interval_to_deadline(kAnswerTimeoutMs, kMillisecondScale, &deadline);
	ControlWaiter *w = nullptr;
	IOLockLock(stateLock);
	while (!w && ready) {
		for (UInt32 i = 0; i < kControlWaiters && !w; i++) {
			if (!controlWaiters[i].waiting)
				w = &controlWaiters[i];
		}
		if (!w && IOLockSleepDeadline(stateLock, controlWaiters, deadline, THREAD_UNINT) == THREAD_TIMED_OUT)
			break;
	}
	if (!w) {
		const bool up = ready;
		IOLockUnlock(stateLock);
		return up ? kIOReturnBusy : kIOReturnNotReady;
	}
	w->waiting = true;
	w->seqno = 0;
	w->status = 0;
	w->done = false;
	IOLockUnlock(stateLock);

	UInt64 s = 0;
	IOReturn r = post(type, message, size, &s, &w->seqno);
	IOLockLock(stateLock);
	while (r == kIOReturnSuccess && !w->done) {
		if (!ready)
			r = kIOReturnNotReady;
		else if (IOLockSleepDeadline(stateLock, &w->done, deadline, THREAD_UNINT) == THREAD_TIMED_OUT && !w->done)
			r = kIOReturnTimeout;
	}
	UInt32 status = w->status;
	w->waiting = false;
	w->seqno = 0;
	IOLockWakeup(stateLock, controlWaiters, false);
	IOLockUnlock(stateLock);
	if (r != kIOReturnSuccess)
		return r;
	return status == 0 ? kIOReturnSuccess : kIOReturnError;
}

IOReturn ReimsGraphics::postLifecycle(UInt32 type, const void *message, UInt32 size, UInt32 replyType, void *reply,
                                      UInt32 replyCapacity, UInt32 *replyLength, UInt64 *seqno, UInt32 timeoutMs)
{
	if (replyLength)
		*replyLength = 0;
	if (!replyType)
		return post(type, message, size, seqno);
	if (!rgfxLifecycleAnswer(replyType)) {
		IOLog("ReimsGraphics: lifecycle %u: no event of type %u answers a waiter\n", type, replyType);
		return kIOReturnUnsupported;
	}
	uint64_t deadline = 0;
	if (rgfxWaitHasDeadline(timeoutMs))
		clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
	const UInt32 interruptible = rgfxWaitInterruptible(timeoutMs) ? THREAD_INTERRUPTIBLE : THREAD_UNINT;
	auto sleepOn = [this, deadline, interruptible](void *event) {
		const wait_result_t r = deadline ? IOLockSleepDeadline(stateLock, event, deadline, interruptible)
		                                 : IOLockSleep(stateLock, event, interruptible);
		return r == THREAD_TIMED_OUT     ? kRgfxSleepTimedOut
		       : r == THREAD_INTERRUPTED ? kRgfxSleepInterrupted
		                                 : kRgfxSleepWoken;
	};
	auto upNow = [this] { return answers(); };
	const RgfxWaiterKind kind = rgfxWaiterKind(type);
	LifecycleWaiter *w = nullptr;
	IOLockLock(stateLock);
	const RgfxWaitEnd took = rgfxAwait(
	    [this, kind, &w] {
		    const int32_t at = rgfxFreeWaiter(kind, [this](uint32_t i) { return lifecycleWaiters[i].replyType == 0; });
		    w = at >= 0 ? &lifecycleWaiters[at] : nullptr;
		    return w != nullptr;
	    },
	    upNow, [&sleepOn, this] { return sleepOn(lifecycleWaiters); });
	if (took != kRgfxWaitAnswered) {
		IOLockUnlock(stateLock);
		return took == kRgfxWaitStopped ? kIOReturnNotReady : kIOReturnBusy;
	}
	w->seqno = 0;
	w->replyType = replyType;
	w->length = 0;
	w->done = false;
	IOLockUnlock(stateLock);

	UInt64 s = 0;
	IOReturn r = post(type, message, size, &s, &w->seqno);
	if (r == kIOReturnSuccess)
		lookForAnswer(w);
	IOLockLock(stateLock);
	if (r == kIOReturnSuccess)
		r = rgfxWaitReturn(rgfxAwait([w] { return w->done; }, upNow, [&sleepOn, w] { return sleepOn(&w->done); }));
	if (r == kIOReturnSuccess) {
		UInt32 n = w->length < replyCapacity ? w->length : replyCapacity;
		if (reply && n)
			memcpy(reply, w->reply, n);
		if (replyLength)
			*replyLength = n;
	}
	w->replyType = 0;
	w->seqno = 0;
	IOLockWakeup(stateLock, lifecycleWaiters, false);
	IOLockUnlock(stateLock);
	if (r != kIOReturnSuccess)
		IOLog("ReimsGraphics: lifecycle %u (seqno %llu): no answer: %s\n", type, s,
		      r == kIOReturnTimeout ? "its deadline passed" : r == kIOReturnAborted ? "its thread was aborted" : "the device stopped");
	if (seqno)
		*seqno = s;
	return r;
}

IOReturn ReimsGraphics::postAnswered(UInt32 type, const void *message, UInt32 size, UInt64 *waiterSeqno)
{
	return post(type, message, size, nullptr, waiterSeqno);
}

IOReturn ReimsGraphics::postDeferred(UInt32 context, UInt32 type, const void *message, UInt32 size, UInt64 *seqno,
                                     const UInt8 *key)
{
	IOLockLock(stateLock);
	const int slot = deferredAnswers->reserve(context, key, rgfxSubmitDeferredReply(type));
	IOLockUnlock(stateLock);
	if (slot < 0)
		return kIOReturnNoResources;
	UInt64 s = 0;
	IOReturn r = post(type, message, size, &s, deferredAnswers->seqnoOf(slot));
	if (r != kIOReturnSuccess) {
		IOLockLock(stateLock);
		deferredAnswers->cancel(slot);
		IOLockUnlock(stateLock);
	}
	if (seqno)
		*seqno = s;
	return r;
}

IOReturn ReimsGraphics::takeDeferred(UInt32 context, UInt64 waitFor, UInt32 timeoutMs, UInt8 *out, UInt32 capacity,
                                     UInt32 *length, UInt32 *count)
{
	uint64_t deadline = 0;
	if (rgfxWaitHasDeadline(timeoutMs))
		clock_interval_to_deadline(timeoutMs, kMillisecondScale, &deadline);
	const UInt32 interruptible = rgfxWaitInterruptible(timeoutMs) ? THREAD_INTERRUPTIBLE : THREAD_UNINT;
	IOLockLock(stateLock);
	const bool any = waitFor == kRgfxTakeAnyAnswer;
	const RgfxWaitEnd end = rgfxAwait(
	    [this, context, waitFor, any] {
		    if (any)
			    return deferredAnswers->any(context) != DeferredAnswers::kWaiting;
		    return waitFor == 0 || deferredAnswers->state(context, waitFor) != DeferredAnswers::kWaiting;
	    },
	    [this] { return answers(); },
	    [this, deadline, interruptible] {
		    const wait_result_t r = deadline ? IOLockSleepDeadline(stateLock, deferredAnswers, deadline, interruptible)
		                                     : IOLockSleep(stateLock, deferredAnswers, interruptible);
		    return r == THREAD_TIMED_OUT     ? kRgfxSleepTimedOut
		           : r == THREAD_INTERRUPTED ? kRgfxSleepInterrupted
		                                     : kRgfxSleepWoken;
	    });
	const bool none = any && deferredAnswers->any(context) == DeferredAnswers::kAbsent;
	*length = *count = 0;
	if (!any)
		*length = deferredAnswers->take(context, out, capacity, count);
	IOLockUnlock(stateLock);
	const IOReturn r = rgfxWaitReturn(end);
	if (r == kIOReturnSuccess && none)
		return kIOReturnNotFound;
	return r;
}

void ReimsGraphics::dropDeferred(UInt32 context)
{
	IOLockLock(stateLock);
	deferredAnswers->drop(context);
	IOLockWakeup(stateLock, deferredAnswers, false);
	IOLockUnlock(stateLock);
}

void ReimsGraphics::forgetDeferred(UInt64 seqno)
{
	IOLockLock(stateLock);
	deferredAnswers->forget(seqno);
	IOLockWakeup(stateLock, deferredAnswers, false);
	IOLockUnlock(stateLock);
}

bool ReimsGraphics::findSharedPipeline(const UInt8 *key, UInt64 seqno, UInt64 objId, RgfxPipelineReflection *out)
{
	if (!sharedPipelines)
		return false;
	IOLockLock(stateLock);
	const bool found = sharedPipelines->find(key, seqno, objId, out);
	IOLockUnlock(stateLock);
	return found;
}

void ReimsGraphics::learnSharedPipeline(const UInt8 *reply, UInt32 length)
{
	if (!sharedPipelines)
		return;
	IOLockLock(stateLock);
	sharedPipelines->learn(reply, length);
	IOLockUnlock(stateLock);
}

void ReimsGraphics::kickWorkLoop()
{
	if (rgfxKickBegin(kickGate))
		kick->interruptOccurred(nullptr, nullptr, 0);
	rgfxKickEnd(kickGate);
}

// MARK: - The accelerator's hooks

void ReimsGraphics::setQueueInterrupt(OSObject *target, QueueInterruptHook hook, QueueInterruptHook filter)
{
	IOSimpleLockLock(interruptLock);
	if (target != queueTarget) {
		if (target)
			target->retain();
		if (queueTarget)
			queueTarget->release();
		queueTarget = target;
	}
	queueHook = hook;
	IOSimpleLockUnlock(interruptLock);
	// The filter runs at primary interrupt context under queueFilterLock: every holder keeps interrupts disabled.
	IOInterruptState state = IOSimpleLockLockDisableInterrupt(queueFilterLock);
	if (target != queueFilterTarget) {
		if (target)
			target->retain();
		if (queueFilterTarget)
			queueFilterTarget->release();
		queueFilterTarget = target;
	}
	queueFilter = filter;
	IOSimpleLockUnlockEnableInterrupt(queueFilterLock, state);
}

void ReimsGraphics::setReleaseAnswer(OSObject *target, ReleaseAnswerHook hook)
{
	IOSimpleLockLock(interruptLock);
	if (target != releaseTarget) {
		if (target)
			target->retain();
		if (releaseTarget)
			releaseTarget->release();
		releaseTarget = target;
	}
	releaseHook = hook;
	IOSimpleLockUnlock(interruptLock);
}

UInt32 ReimsGraphics::memoryRoom() const
{
	const UInt32 room = load32(ring(RGFX_CONTROL_SUBMIT_OFFSET) + kRingMemoryRoom);
	return room ? room + 1 : 0;
}

IOReturn ReimsGraphics::postReleases(const RgfxBlockRelease *releases, UInt32 count, UInt64 *const *waiterSeqnos,
                                     UInt32 *posted)
{
	if (posted)
		*posted = 0;
	for (UInt32 i = 0; i < count; i++) {
		const IOReturn r = post(RGFX_CMD_BLOCK_RELEASE, &releases[i], sizeof(releases[i]), nullptr,
		                        waiterSeqnos ? waiterSeqnos[i] : nullptr);
		if (r != kIOReturnSuccess)
			return r;
		if (posted)
			(*posted)++;
	}
	return kIOReturnSuccess;
}

IOReturn ReimsGraphics::postRun(UInt32 type, const void *messages, UInt32 size, UInt32 count,
                                UInt64 *const *waiterSeqnos, UInt32 *posted)
{
	if (posted)
		*posted = 0;
	const UInt8 *bytes = static_cast<const UInt8 *>(messages);
	UInt32 done = 0;
	while (done < count) {
		const UInt8 *at = bytes;
		UInt32 len = 0;
		UInt32 t = type;
		if (type == 0) {
			RgfxMsgHeader h;
			memcpy(&h, at, sizeof(h));
			t = h.type;
			len = h.size;
		} else {
			len = size;
		}
		const IOReturn r = post(t, at, len, nullptr, waiterSeqnos ? waiterSeqnos[done] : nullptr);
		if (r != kIOReturnSuccess)
			return r;
		bytes += len;
		done++;
		if (posted)
			(*posted)++;
	}
	return kIOReturnSuccess;
}

// MARK: - The work loop

void ReimsGraphics::serviceAction(OSObject *owner, IOInterruptEventSource *sender, int)
{
	ReimsGraphics *self = static_cast<ReimsGraphics *>(owner);
	rgfxVectorCount(sender == self->kick ? gRgfxVectorCounts.kickPasses : gRgfxVectorCounts.vectorPasses);
	self->service();
}

bool ReimsGraphics::filterAction(OSObject *owner, IOFilterInterruptEventSource *)
{
	ReimsGraphics *self = static_cast<ReimsGraphics *>(owner);
	rgfxVectorCount(gRgfxVectorCounts.interrupts);
	if (__atomic_load_n(&self->ready, __ATOMIC_ACQUIRE)) {
		if (self->queueFilterLock && self->queueFilterTarget) {
			IOSimpleLockLock(self->queueFilterLock);
			if (self->queueFilter)
				self->queueFilter(self->queueFilterTarget);
			IOSimpleLockUnlock(self->queueFilterLock);
		}
		const volatile UInt8 *events = self->ring(RGFX_CONTROL_COMPLETE_OFFSET);
		const uint32_t wants = rgfxPassWants(
		    self->room, self->passWords, [events] { return load64(events + kRingProducer); },
		    [] { return rgfxSurfaceLocksWaiting(); });
		rgfxVectorCountWants(wants);
		if (!rgfxFilterAnswer(wants))
			return false;
	}
	rgfxVectorCount(gRgfxVectorCounts.filterPasses);
	return true;
}

void ReimsGraphics::service()
{
	if (!ready)
		return;
	const UInt64 followed = __atomic_load_n(&passWords.passConsumed, __ATOMIC_RELAXED);
	takeCompletions();
	rgfxPassTook(passWords, consumed);
	if (consumed != followed)
		passWords.retry = 0;
	// The host has moved on: a post waiting for room on the control ring looks again.
	if (rgfxRingRoomPass(room)) {
		IOLockLock(stateLock);
		IOLockWakeup(stateLock, &room, false);
		IOLockUnlock(stateLock);
	}
	// The queues' completions share the vector: the accelerator looks at its rings.
	IOSimpleLockLock(interruptLock);
	OSObject *queues = queueTarget;
	QueueInterruptHook queuesHook = queueHook;
	if (queues)
		queues->retain();
	IOSimpleLockUnlock(interruptLock);
	if (queues) {
		if (queuesHook)
			queuesHook(queues);
		queues->release();
	}
}

void ReimsGraphics::takeCompletions()
{
	struct Ring {
		ReimsGraphics *self;
		volatile UInt8 *events;
		uint64_t producer() { return load64(events + kRingProducer); }
		void take(uint64_t end) { self->drainEvents(end); }
		void arm()
		{
			store32(events + kRingArmed, 1);
			fullFence();
		}
	} completions = {this, ring(RGFX_CONTROL_COMPLETE_OFFSET)};
	rgfxTakeAndArm(completions, consumed, armedAt);
}

IOReturn ReimsGraphics::takeAction(OSObject *owner, void *waiter, void *, void *, void *)
{
	ReimsGraphics *self = static_cast<ReimsGraphics *>(owner);
	if (!self->ready)
		return kIOReturnSuccess;
	const LifecycleWaiter *w = static_cast<const LifecycleWaiter *>(waiter);
	const bool answered = w && __atomic_load_n(&w->done, __ATOMIC_ACQUIRE);
	const UInt64 from = self->eventsTaken;
	self->takeCompletions();
	const bool own = w && !answered && __atomic_load_n(&w->done, __ATOMIC_ACQUIRE);
	if (rgfxTakeKicks(self->eventsTaken - from, own)) {
		rgfxVectorCount(gRgfxVectorCounts.takeKicks);
		self->kickWorkLoop();
	}
	return kIOReturnSuccess;
}

void ReimsGraphics::lookForAnswer(const LifecycleWaiter *w)
{
	IOCommandGate *gate = lookGate;
	if (!ready || !gate)
		return;
	gate->retain();
	volatile UInt8 *events = ring(RGFX_CONTROL_COMPLETE_OFFSET);
	uint64_t span = 0;
	nanoseconds_to_absolutetime(kRgfxAnswerLookNs, &span);
	rgfxLookForAnswer(
	    mach_absolute_time() + span, [] { return mach_absolute_time(); },
	    [this, w] { return !__atomic_load_n(&ready, __ATOMIC_RELAXED) || __atomic_load_n(&w->done, __ATOMIC_ACQUIRE); },
	    [events] { return load64(events + kRingProducer) != load64(events + kRingConsumer); },
	    [gate, w] {
		    return gate->attemptAction(&ReimsGraphics::takeAction, const_cast<LifecycleWaiter *>(w)) == kIOReturnSuccess;
	    },
	    [] { rgfxAnswerLookPause(); });
	gate->release();
}

void ReimsGraphics::drainEvents(UInt64 end)
{
	volatile UInt8 *header = ring(RGFX_CONTROL_COMPLETE_OFFSET);
	volatile UInt8 *bytes = header + RGFX_RING_HEADER_SIZE;
	const UInt64 from = consumed;
	while (consumed != end) {
		if (end - consumed > kRingBytes) {
			consumed = end;
			break;
		}
		UInt32 offset = static_cast<UInt32>(consumed % kRingBytes);
		UInt32 tail = kRingBytes - offset;
		if (tail < kHeaderBytes) {
			consumed += tail;
			continue;
		}
		const volatile UInt8 *m = bytes + offset;
		UInt32 type = field32(m, 0);
		UInt32 size = field32(m, 4);
		UInt64 seqno = *reinterpret_cast<const volatile UInt64 *>(m + 8);
		if (type == RGFX_MSG_PAD) {
			consumed += tail;
			continue;
		}
		if (size < kHeaderBytes || size % kMsgAlign || size > tail || size > end - consumed) {
			IOLog("ReimsGraphics: malformed event (type %u, size %u); skipping the ring's contents\n", type, size);
			consumed = end;
			break;
		}
		handleEvent(type, seqno, m + kHeaderBytes, size - kHeaderBytes);
		consumed += size;
		eventsTaken++;
	}
	if (consumed != from)
		store64(header + kRingConsumer, consumed);
}

void ReimsGraphics::handleEvent(UInt32 type, UInt64 seqno, const volatile UInt8 *payload, UInt32 size)
{
	switch (type) {
	case RGFX_EVT_COMPLETE: {
		if (answerLifecycle(type, seqno, payload, size))
			return;
		UInt32 status = size >= sizeof(uint32_t) ? field32(payload, 0) : kStatusUnreadable;
		// A block release's, which no thread waits for: the accelerator's.
		IOSimpleLockLock(interruptLock);
		OSObject *releases = releaseTarget;
		ReleaseAnswerHook releasesHook = releaseHook;
		if (releases)
			releases->retain();
		IOSimpleLockUnlock(interruptLock);
		if (releases) {
			const bool released = releasesHook && releasesHook(releases, seqno, status);
			releases->release();
			if (released)
				return;
		}
		answer(seqno, status);
		if (seqno == scanoutSeqno)
			scanoutStatus = status;
		if (seqno == vblankSeqno)
			vblankStatus = status;
		return;
	}
	case RGFX_EVT_DISPLAYS: {
		// payload: u32 count, then per display {u32 id, u32 connected, u32 ?, u32 modeCount, modes 12 bytes each}.
		UInt32 status = kStatusUnreadable;
		if (size >= 4) {
			UInt32 count = field32(payload, 0);
			const volatile UInt8 *at = payload + 4;
			const volatile UInt8 *end = payload + size;
			status = 0;
			for (UInt32 i = 0; i < count && at + 16 <= end; i++) {
				UInt32 entry[4];
				for (UInt32 k = 0; k < 4; k++)
					entry[k] = field32(at, 4 * k);
				at += 16;
				// With RGFX_FEATURE_DISPLAY_SCALE (taken), each entry is followed by its 8-byte RgfxDisplayScale.
				if (displayScaleTaken && at + 8 <= end)
					at += 8;
				UInt32 mode[3] = {0, 0, 0};
				if (entry[3] && at + 12 <= end) {
					for (UInt32 k = 0; k < 3; k++)
						mode[k] = field32(at, 4 * k);
				}
				IOLog("ReimsGraphics: display %u %s, %u modes, first %ux%u at %u mHz\n", entry[0],
				      entry[1] ? "connected" : "disconnected", entry[3], mode[0], mode[1], mode[2]);
				if (i == 0) {
					displayId = entry[0];
					haveDisplay = true;
					modeCount = entry[3];
					firstWidth = mode[0];
					firstHeight = mode[1];
					firstRefreshMhz = mode[2];
				}
				at += 12ull * entry[3];
			}
		}
		answer(seqno, status);
		return;
	}
	case RGFX_EVT_SUBMIT_ROOM:
		__atomic_fetch_add(&roomRecords, 1, __ATOMIC_RELAXED);
		return;
	case RGFX_EVT_VBLANK:
		vblanks++;
		return;
	case RGFX_EVT_SURFACE_HOLD_LOWERED:
		// The host lowered a hold word a CPU lock waits on: the pass's end wakes the waiting locks (queueInterrupt).
		return;
	case RGFX_EVT_KEY: {
		if (size < 16)
			return;
		UInt32 page = field32(payload, 0);
		UInt32 usage = field32(payload, 4);
		UInt32 value = field32(payload, 8);
		if ((__atomic_fetch_or(&rgfxInputLogged, 1u, __ATOMIC_RELAXED) & 1u) == 0)
			IOLog("ReimsGraphics: input KEY page 0x%x usage 0x%x value %u\n", page, usage, value);
		openvmm_hid_post_key(page, usage, value);
		return;
	}
	case RGFX_EVT_POINTER_ABS: {
		if (size < 24)
			return;
		int32_t x = static_cast<int32_t>(field32(payload, 0));
		int32_t y = static_cast<int32_t>(field32(payload, 4));
		UInt32 width = field32(payload, 8);
		UInt32 height = field32(payload, 12);
		UInt32 buttons = field32(payload, 16);
		if ((__atomic_fetch_or(&rgfxInputLogged, 2u, __ATOMIC_RELAXED) & 2u) == 0)
			IOLog("ReimsGraphics: input POINTER_ABS %d,%d of %ux%u buttons 0x%x\n", x, y, width,
			      height, buttons);
		openvmm_hid_post_pointer(x, y, width, height, buttons);
		return;
	}
	case RGFX_EVT_WHEEL: {
		if (size < 16)
			return;
		int32_t up = static_cast<int32_t>(field32(payload, 0));
		int32_t left = static_cast<int32_t>(field32(payload, 4));
		int32_t fineUp = static_cast<int32_t>(field32(payload, 8));
		int32_t fineLeft = static_cast<int32_t>(field32(payload, 12));
		if ((__atomic_fetch_or(&rgfxInputLogged, 4u, __ATOMIC_RELAXED) & 4u) == 0)
			IOLog("ReimsGraphics: input WHEEL up %d left %d fine %d,%d\n", up, left, fineUp, fineLeft);
		openvmm_hid_post_wheel(up, left, fineUp, fineLeft);
		return;
	}
	case RGFX_EVT_TOUCHSCREEN: {
		// payload: u32 count, u32 mode_width, u32 mode_height, then per finger {u32 id, u32 reserved,
		// i32 x, i32 y}, up to RGFX_TOUCHSCREEN_MAX.
		if (size < 12)
			return;
		uint32_t count = field32(payload, 0);
		uint32_t width = field32(payload, 4);
		uint32_t height = field32(payload, 8);
		if (count > RGFX_TOUCHSCREEN_MAX)
			count = RGFX_TOUCHSCREEN_MAX;
		if (12u + count * 16u > size)
			return;
		int32_t xs[RGFX_TOUCHSCREEN_MAX];
		int32_t ys[RGFX_TOUCHSCREEN_MAX];
		uint32_t ids[RGFX_TOUCHSCREEN_MAX];
		for (uint32_t i = 0; i < count; i++) {
			const volatile UInt8 *finger = payload + 12 + i * 16;
			ids[i] = field32(finger, 0);
			xs[i] = static_cast<int32_t>(field32(finger, 8));
			ys[i] = static_cast<int32_t>(field32(finger, 12));
		}
		if ((__atomic_fetch_or(&rgfxInputLogged, 8u, __ATOMIC_RELAXED) & 8u) == 0)
			IOLog("ReimsGraphics: input TOUCHSCREEN %u fingers of %ux%u\n", count, width, height);
		openvmm_hid_post_touch(xs, ys, ids, count, width, height);
		return;
	}
	case RGFX_EVT_TOUCHES:
		pointerTouches(payload, size);
		return;
	case RGFX_EVT_DISPLAY_CHANGED:
	case RGFX_EVT_RESUMED:
		return;
	default:
		if (rgfxLifecycleAnswer(type))
			answerLifecycle(type, seqno, payload, size);
		return;
	}
}

bool ReimsGraphics::answerLifecycle(UInt32 type, UInt64 seqno, const volatile UInt8 *payload, UInt32 size)
{
	if (seqno == 0)
		return false;
	bool found = false;
	IOLockLock(stateLock);
	for (UInt32 i = 0; i < kLifecycleWaiters && !found; i++) {
		LifecycleWaiter &w = lifecycleWaiters[i];
		if (w.replyType != type || w.done || __atomic_load_n(&w.seqno, __ATOMIC_ACQUIRE) != seqno)
			continue;
		found = true;
		RgfxMsgHeader h = {type, size + kHeaderBytes, seqno};
		UInt32 n = size + kHeaderBytes < kLifecycleReplyMax ? size + kHeaderBytes : kLifecycleReplyMax;
		memcpy(w.reply, &h, kHeaderBytes);
		for (UInt32 b = kHeaderBytes; b < n; b++)
			w.reply[b] = payload[b - kHeaderBytes];
		w.length = n;
		w.done = true;
		IOLockWakeup(stateLock, &w.done, true);
	}
	bool refused = false;
	UInt8 refusedKey[DeferredAnswers::kKeyBytes];
	if (!found && deferredAnswers->answer(RgfxMsgHeader{type, size + kHeaderBytes, seqno}, payload, size, &refused, refusedKey)) {
		found = true;
		if (sharedPipelines && type == RGFX_EVT_PIPELINE_REFLECTION) {
			UInt8 reply[SharedPipelines::kKeyedReplyBytes];
			RgfxMsgHeader h = {type, size + kHeaderBytes, seqno};
			UInt32 n = size + kHeaderBytes < sizeof(reply) ? size + kHeaderBytes : sizeof(reply);
			memcpy(reply, &h, kHeaderBytes);
			for (UInt32 b = kHeaderBytes; b < n; b++)
				reply[b] = payload[b - kHeaderBytes];
			sharedPipelines->answered(reply, n, refused ? refusedKey : nullptr);
		}
		IOLockWakeup(stateLock, deferredAnswers, false);
	}
	IOLockUnlock(stateLock);
	return found;
}

void ReimsGraphics::answer(UInt64 seqno, UInt32 status)
{
	if (seqno == 0)
		return;
	IOLockLock(stateLock);
	for (UInt32 i = 0; i < kControlWaiters; i++) {
		ControlWaiter &w = controlWaiters[i];
		if (w.waiting && !w.done && __atomic_load_n(&w.seqno, __ATOMIC_ACQUIRE) == seqno) {
			w.status = status;
			w.done = true;
			IOLockWakeup(stateLock, &w.done, true);
			break;
		}
	}
	IOLockUnlock(stateLock);
}

// MARK: - Display 0's control messages

bool ReimsGraphics::setupDisplay()
{
	RgfxGetDisplays getDisplays = {};
	const IOReturn r = command(RGFX_CMD_GET_DISPLAYS, &getDisplays, sizeof(getDisplays));
	if (r != kIOReturnSuccess || !haveDisplay) {
		IOLog("ReimsGraphics: no display listing (0x%x), %u modes\n", r, modeCount);
		return false;
	}
	IOLog("ReimsGraphics: display %u connected, %u modes, first %ux%u at %u mHz\n", displayId, modeCount, firstWidth,
	      firstHeight, firstRefreshMhz);
	return true;
}

IOReturn ReimsGraphics::setupScanout()
{
	// The seqnos come from post() (writeLocked stamps the header and *seqno together before publishing), so the
	// COMPLETE answers match; the header fields here are placeholders.
	scanoutStatus = 0xffffffff;
	vblankStatus = 0xffffffff;
	// No VBLANK events: nothing in this driver consumes them (compositor pacing is the vsync=60 timer), and the host
	// would otherwise wake and interrupt the guest at every refresh. The command is still posted for its COMPLETE.
	RgfxSetVblank vblank = {{RGFX_CMD_SET_VBLANK, sizeof(vblank), 0}, displayId, 0};
	if (post(RGFX_CMD_SET_VBLANK, &vblank, sizeof(vblank), &vblankSeqno) != kIOReturnSuccess)
		vblankSeqno = 0;
	RgfxSetScanout scanout = {{RGFX_CMD_SET_SCANOUT, sizeof(scanout), 0}, displayId,
	                          kScanoutWidth, kScanoutHeight, kScanoutWidth * 4, RGFX_ALLOCATIONS_OFFSET};
	// The console's video is the reims scanout room only when openvmm-gop=1 moved it there (the video's base then lies in BAR2).
	PE_Video video = {};
	PE_current_console(&video);
	const bool redirected = video.v_baseAddr >= regionPhys && video.v_baseAddr < regionPhys + regionSize;
	if (redirected && video.v_width != 0 && video.v_height != 0 && video.v_depth == 32 && video.v_rotate == 0 &&
	    video.v_rowBytes >= video.v_width * 4 && video.v_rowBytes <= kScanoutMapBytes / video.v_height) {
		scanout.width = static_cast<uint32_t>(video.v_width);
		scanout.height = static_cast<uint32_t>(video.v_height);
		scanout.stride = static_cast<uint32_t>(video.v_rowBytes);
	} else if (pixels != nullptr) {
		for (UInt32 y = 0; y < kScanoutHeight; y++) {
			volatile UInt8 *row = pixels + y * kScanoutWidth * 4;
			for (UInt32 x = 0; x < kScanoutWidth; x++) {
				const UInt32 bar = x * 8 / kScanoutWidth;
				const UInt8 level = static_cast<UInt8>(0x40 + (y * 0xbf / kScanoutHeight));
				row[x * 4 + 0] = (bar & 4) ? level : 0;
				row[x * 4 + 1] = (bar & 2) ? level : 0;
				row[x * 4 + 2] = (bar & 1) ? level : 0;
				row[x * 4 + 3] = 0xff;
			}
		}
	}
	fullFence();
	if (post(RGFX_CMD_SET_SCANOUT, &scanout, sizeof(scanout), &scanoutSeqno) != kIOReturnSuccess)
		scanoutSeqno = 0;
	for (unsigned i = 0; i < 300 && (scanoutStatus == 0xffffffff || vblankStatus == 0xffffffff); i++)
		IOSleep(10);
	IOLog("ReimsGraphics: scanout %ux%u, row %u, at 0x%x: status %u, vblank status %u, %llu vblanks, %llu events\n",
	      scanout.width, scanout.height, scanout.stride, RGFX_ALLOCATIONS_OFFSET, scanoutStatus, vblankStatus, vblanks,
	      eventsTaken);
	return scanoutStatus == 0 ? kIOReturnSuccess : kIOReturnError;
}

// RgfxTrackpadDevice.cpp's bridge (the device is compiled with IOHIDFamily's headers, this file not).
extern "C" RgfxTrackpadDevice *rgfxTrackpadMake(IOService *provider);
extern "C" void rgfxTrackpadPut(RgfxTrackpadDevice *trackpad, const RgfxTouched *touched);
extern "C" bool rgfxTrackpadTaken(const RgfxTrackpadDevice *trackpad);
extern "C" void rgfxTrackpadEnd(RgfxTrackpadDevice *trackpad);

// MARK: - The guest's trackpad

// handleEvent's TOUCHES, on the device's work loop: the fingers on the guest's trackpad now. The first
// has the trackpad made, which its own fingers are too early for (RgfxTrackpadDevice.hpp).
void ReimsGraphics::pointerTouches(const volatile UInt8 *payload, UInt32 size)
{
	RgfxTouched touched = {};
	if (!rgfxTouchesRead(payload, size, &touched)) {
		IOLog("ReimsGraphics: a TOUCHES of %u bytes touches nothing\n", size);
		return;
	}
	if (RgfxTrackpadDevice *trackpad = __atomic_load_n(&trackpadDevice, __ATOMIC_ACQUIRE)) {
		rgfxTrackpadPut(trackpad, &touched);
		return;
	}
	thread_call_t call = __atomic_load_n(&trackpadCall, __ATOMIC_ACQUIRE);
	if (call && !trackpadAsked) {
		trackpadAsked = true;
		thread_call_enter(call);
	}
}

// Names the guest's devices that scroll to the host: the trackpad alone where one can be made
// (SCROLL_DEVICES). The wheel is the host's own WHEEL, so no wheel device is named here.
void ReimsGraphics::nameScrollDevices(bool trackpad)
{
	RgfxScrollDevices devices = {};
	devices.devices = trackpad ? RGFX_SCROLL_DEVICE_TOUCHES : 0;
	if (post(RGFX_CMD_SCROLL_DEVICES, &devices, sizeof(devices)) != kIOReturnSuccess)
		IOLog("ReimsGraphics: SCROLL_DEVICES was not sent\n");
	else
		trackpadTold = trackpad;
}

// The thread call that makes the trackpad, and comes again every 15 s until macOS's driver takes it with
// its feature-report handshake: this guest's boot reaches macOS's input stack long after the host's first
// TOUCHES. Where the driver has not taken it after four minutes, the TOUCHES are dropped and the host
// scrolls the guest's other devices from there, as it did before.
void ReimsGraphics::makeTrackpad(thread_call_param_t framebuffer, thread_call_param_t)
{
	ReimsGraphics *me = static_cast<ReimsGraphics *>(framebuffer);
	RgfxTrackpadDevice *trackpad = __atomic_load_n(&me->trackpadDevice, __ATOMIC_ACQUIRE);
	if (!trackpad) {
		trackpad = rgfxTrackpadMake(me);
		__atomic_store_n(&me->trackpadDevice, trackpad, __ATOMIC_RELEASE);
		if (trackpad)
			IOLog("ReimsGraphics: the guest's trackpad is up\n");
	}
	if (trackpad && rgfxTrackpadTaken(trackpad)) {
		if (!me->trackpadTold) {
			IOLog("ReimsGraphics: the guest's trackpad is taken: TOUCHES go on\n");
			me->trackpadTries = 0;
			me->nameScrollDevices(true);
		}
		return;
	}
	if (me->trackpadTries >= 16) {
		if (me->trackpadTold) {
			IOLog("ReimsGraphics: %s: the guest's scroller takes the host's touchpad\n",
			      trackpad ? "macOS's driver did not take the guest's trackpad" : "the guest's trackpad did not start");
			me->nameScrollDevices(false);
		}
		return;
	}
	me->trackpadTries++;
	uint64_t deadline = 0;
	clock_interval_to_deadline(15, kSecondScale, &deadline);
	if (thread_call_t call = __atomic_load_n(&me->trackpadCall, __ATOMIC_ACQUIRE))
		thread_call_enter_delayed(call, deadline);
}

// The device's stop: nothing is put on the trackpad again, and it goes.
void ReimsGraphics::stopPointerDevice()
{
	if (thread_call_t call = __atomic_exchange_n(&trackpadCall, nullptr, __ATOMIC_ACQ_REL)) {
		thread_call_cancel_wait(call);
		thread_call_cancel_wait(call);
		thread_call_free(call);
	}
	if (RgfxTrackpadDevice *trackpad = __atomic_exchange_n(&trackpadDevice, nullptr, __ATOMIC_ACQ_REL))
		rgfxTrackpadEnd(trackpad);
	trackpadAsked = false;
	trackpadTold = false;
	trackpadTries = 0;
}

// MARK: - IOService

IODeviceMemory *ReimsGraphics::copyRegion() const
{
	if (region)
		region->retain();
	return region;
}

ReimsGraphics *ReimsGraphics::copyDisplay(UInt32 display)
{
	if (display != 0)
		return nullptr;
	retain();
	return this;
}

// MARK: - Presenting a surface on the host display

bool ReimsGraphics::presentSurface(OSObject *surface)
{
	if (!ready || !started || !surface)
		return false;
	const uint32_t surfaceId = rgfxIOSurfaceID(surface);
	if (!surfaceId)
		return false;
	RgfxPresentSurface present = {{RGFX_CMD_PRESENT_SURFACE, sizeof(present), 0}, displayId, surfaceId, 0, 0};
	return post(RGFX_CMD_PRESENT_SURFACE, &present, sizeof(present)) == kIOReturnSuccess;
}

void ReimsGraphics::nameAccelerator(const char *path)
{
	if (path) {
		strlcpy(acceleratorName, path, sizeof(acceleratorName));
	} else {
		acceleratorName[0] = 0;
	}
}

#if defined(__arm64e__)
void ReimsGraphics::windowServerOpened(int pid)
{
	IOLog("ReimsGraphics: WindowServer (pid %d) opened the framebuffer\n", pid);
}
#endif

bool ReimsGraphics::start(IOService *provider)
{
	pci = OSDynamicCast(IOPCIDevice, provider);
	if (!pci)
		return false;
	pci->setMemoryEnable(true);
	pci->setBusMasterEnable(true);

	registerMap = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0);
	if (!registerMap) {
		IOLog("ReimsGraphics: BAR0 not mapped\n");
		return false;
	}
	registers = reinterpret_cast<volatile UInt8 *>(registerMap->getVirtualAddress());
	const UInt32 magic = readRegister(RGFX_REG_MAGIC), version = readRegister(RGFX_REG_VERSION);
	const UInt64 offeredFeatures =
	    (static_cast<uint64_t>(readRegister(RGFX_REG_FEATURES_HI)) << 32) | readRegister(RGFX_REG_FEATURES_LO);
	const UInt64 regionSizeReg =
	    (static_cast<uint64_t>(readRegister(RGFX_REG_REGION_SIZE_HI)) << 32) | readRegister(RGFX_REG_REGION_SIZE_LO);
	IOLog("ReimsGraphics: magic %08x version %u features %016llx ext %08x region 0x%llx status %u\n", magic, version,
	      offeredFeatures, readRegister(RGFX_REG_FEATURES_EXT), regionSizeReg, readRegister(RGFX_REG_STATUS));
	if (magic != RGFX_MAGIC || version != RGFX_VERSION)
		return false;

	region = pci->getDeviceMemoryWithRegister(kIOPCIConfigBaseAddress2);
	if (!region) {
		IOLog("ReimsGraphics: BAR2 not found\n");
		return false;
	}
	region->retain();
	regionPhys = region->getPhysicalAddress();
	regionSize = region->getLength();
	if (regionSizeReg < regionSize)
		regionSize = regionSizeReg;
	if (regionPhys == 0 || regionSize < RGFX_CONTEXT_ALLOCATIONS_OFFSET + RGFX_CURSOR_SPAN ||
	    regionSize > region->getLength()) {
		IOLog("ReimsGraphics: BAR2 is 0x%llx bytes at 0x%llx, the region 0x%llx\n", region->getLength(), regionPhys,
		      regionSize);
		return false;
	}
	IODeviceMemory *span = IODeviceMemory::withRange(regionPhys, RGFX_ALLOCATIONS_OFFSET);
	ringMap = span ? span->map(kIOMapAnywhere | kIOMapCopybackCache) : nullptr;
	if (span)
		span->release();
	span = IODeviceMemory::withRange(regionPhys + RGFX_ALLOCATIONS_OFFSET, kScanoutMapBytes);
	scanoutMap = span ? span->map(kIOMapAnywhere | kIOMapCopybackCache) : nullptr;
	if (span)
		span->release();
	if (!ringMap || !scanoutMap) {
		IOLog("ReimsGraphics: BAR2 not mapped\n");
		return false;
	}
	rings = reinterpret_cast<volatile UInt8 *>(ringMap->getVirtualAddress());
	pixels = reinterpret_cast<volatile UInt8 *>(scanoutMap->getVirtualAddress());

	int msixIndex = -1;
	for (int i = 0;; i++) {
		int type = 0;
		if (pci->getInterruptType(i, &type) != kIOReturnSuccess)
			break;
		if (type & (kIOInterruptTypePCIMessaged | kIOInterruptTypePCIMessagedX)) {
			msixIndex = i;
			break;
		}
	}
	if (msixIndex < 0) {
		IOLog("ReimsGraphics: no MSI-X interrupt\n");
		return false;
	}
	workLoop = IOWorkLoop::workLoop();
	if (workLoop) {
		msix = IOFilterInterruptEventSource::filterInterruptEventSource(this, serviceAction, filterAction, pci, msixIndex);
		kick = IOInterruptEventSource::interruptEventSource(this, serviceAction);
	}
	if (!msix || !kick || workLoop->addEventSource(msix) != kIOReturnSuccess ||
	    workLoop->addEventSource(kick) != kIOReturnSuccess) {
		IOLog("ReimsGraphics: no work loop\n");
		return false;
	}
	rgfxKickOpen(kickGate);
	lookGate = IOCommandGate::commandGate(this);
	if (lookGate && workLoop->addEventSource(lookGate) != kIOReturnSuccess)
		OSSafeReleaseNULL(lookGate);

	submitLock = IOSimpleLockAlloc();
	stateLock = IOLockAlloc();
	interruptLock = IOSimpleLockAlloc();
	queueFilterLock = IOSimpleLockAlloc();
	controlWaiters = static_cast<ControlWaiter *>(IOMalloc(sizeof(ControlWaiter) * kControlWaiters));
	lifecycleWaiters = static_cast<LifecycleWaiter *>(IOMalloc(sizeof(LifecycleWaiter) * kLifecycleWaiters));
	deferredAnswers = static_cast<DeferredAnswers *>(IOMalloc(sizeof(DeferredAnswers)));
	sharedPipelines = static_cast<SharedPipelines *>(IOMalloc(sizeof(SharedPipelines)));
	if (!submitLock || !stateLock || !interruptLock || !queueFilterLock || !controlWaiters || !lifecycleWaiters ||
	    !deferredAnswers || !sharedPipelines) {
		IOLog("ReimsGraphics: no memory for the rings' state\n");
		return false;
	}
	bzero(controlWaiters, sizeof(ControlWaiter) * kControlWaiters);
	bzero(lifecycleWaiters, sizeof(LifecycleWaiter) * kLifecycleWaiters);
	bzero(deferredAnswers, sizeof(DeferredAnswers));
	bzero(sharedPipelines, sizeof(SharedPipelines));
	scanoutMapBytes = kScanoutMapBytes;

	// The device from scratch: reset, then the features this core takes of the host's offer, then take the rings'
	// counters as they stand and say the driver is ready.
	taken = true;
	writeRegister(RGFX_REG_STATUS, RGFX_STATUS_RESET);
	{
		const uint64_t offered =
		    (static_cast<uint64_t>(readRegister(RGFX_REG_FEATURES_HI)) << 32) | readRegister(RGFX_REG_FEATURES_LO);
		const uint64_t wanted = offered & kCarriedFeatures;
		writeRegister(RGFX_REG_DRIVER_FEATURES_LO, static_cast<UInt32>(wanted));
		writeRegister(RGFX_REG_DRIVER_FEATURES_HI, static_cast<UInt32>(wanted >> 32));
		const uint64_t took =
		    (static_cast<uint64_t>(readRegister(RGFX_REG_DRIVER_FEATURES_HI)) << 32) | readRegister(RGFX_REG_DRIVER_FEATURES_LO);
		IOLog("ReimsGraphics: features offered 0x%llx, wanted 0x%llx, taken 0x%llx\n", offered, wanted, took);
		setProperty("RgfxFeaturesOffered", offered, 64);
		setProperty("RgfxFeaturesTaken", took, 64);
		const UInt32 offeredExt = readRegister(RGFX_REG_FEATURES_EXT);
		const UInt32 wantedExt = offeredExt & kCarriedExt;
		writeRegister(RGFX_REG_DRIVER_FEATURES_EXT, wantedExt);
		const UInt32 tookExt = readRegister(RGFX_REG_DRIVER_FEATURES_EXT);
		displayScaleTaken = (took & RGFX_FEATURE_DISPLAY_SCALE) != 0;
		IOLog("ReimsGraphics: features 64 to 95 offered 0x%x, wanted 0x%x, taken 0x%x\n", offeredExt, wantedExt, tookExt);
		setProperty("RgfxFeaturesExtOffered", offeredExt, 32);
		setProperty("RgfxFeaturesExtTaken", tookExt, 32);
	}
	// The first seqno is 1: 0 is not a request (answer() and answerLifecycle() ignore it).
	nextSeqno = 1;
	produced = load64(ring(RGFX_CONTROL_SUBMIT_OFFSET) + kRingProducer);
	consumed = load64(ring(RGFX_CONTROL_COMPLETE_OFFSET) + kRingConsumer);
	passWords = {consumed, 0};
	armedAt = kRgfxNotArmed;
	writeRegister(RGFX_REG_STATUS, RGFX_STATUS_DRIVER_READY);
	__atomic_store_n(&ready, true, __ATOMIC_RELEASE);
	msix->enable();
	kick->enable();
	kickWorkLoop();

	if (!setupDisplay()) {
		IOLog("ReimsGraphics: no usable display\n");
		goto fail;
	}
	IOSleep(10);
	setupScanout();
	// The trackpad is made once the host has a touchpad's fingers for it (RgfxTrackpadDevice.hpp).
	__atomic_store_n(&trackpadCall, thread_call_allocate(makeTrackpad, this), __ATOMIC_RELEASE);
	nameScrollDevices(trackpadCall != nullptr);
	__atomic_store_n(&started, true, __ATOMIC_RELEASE);
	return true;

fail:
	__atomic_store_n(&started, false, __ATOMIC_RELEASE);
	quiesce();
	teardown();
	return false;
}

bool ReimsGraphics::willTerminate(IOService *provider, IOOptionBits options)
{
	endAnswers();
	return super::willTerminate(provider, options);
}

void ReimsGraphics::endAnswers()
{
	if (stateLock) {
		IOLockLock(stateLock);
		__atomic_store_n(&ready, false, __ATOMIC_RELEASE);
		for (UInt32 i = 0; i < kControlWaiters; i++)
			IOLockWakeup(stateLock, &controlWaiters[i].done, false);
		for (UInt32 i = 0; i < kLifecycleWaiters; i++)
			IOLockWakeup(stateLock, &lifecycleWaiters[i].done, false);
		IOLockWakeup(stateLock, controlWaiters, false);
		IOLockWakeup(stateLock, lifecycleWaiters, false);
		IOLockWakeup(stateLock, deferredAnswers, false);
		IOLockWakeup(stateLock, &room, false);
		IOLockUnlock(stateLock);
		rgfxSurfaceLocksStopped();
		rgfxSharedTexturesStopped();
	} else {
		__atomic_store_n(&ready, false, __ATOMIC_RELEASE);
	}
}

void ReimsGraphics::quiesce()
{
	endAnswers();
	if (kickGate.open) {
		rgfxKickClose(kickGate, [] { IOSleep(1); });
		if (kick && workLoop)
			workLoop->removeEventSource(kick);
	}
	if (msix) {
		msix->disable();
		if (workLoop)
			workLoop->removeEventSource(msix);
	}
	if (taken) {
		taken = false;
		writeRegister(RGFX_REG_STATUS, RGFX_STATUS_RESET);
	}
}

void ReimsGraphics::teardown()
{
	// The mappings and locks go at the free (releaseMappings), as nothing else touches the device once stopped.
}

void ReimsGraphics::stop(IOService *provider)
{
	__atomic_store_n(&started, false, __ATOMIC_RELEASE);
	quiesce();
	stopPointerDevice();
	super::stop(provider);
}

void ReimsGraphics::releaseMappings()
{
	IOMemoryMap *maps[] = {scanoutMap, ringMap, registerMap};
	for (IOMemoryMap *m : maps) {
		if (m)
			m->release();
	}
	scanoutMap = ringMap = registerMap = nullptr;
	rings = pixels = registers = nullptr;
	if (region) {
		region->release();
		region = nullptr;
	}
}

void ReimsGraphics::free()
{
	if (msix) {
		msix->release();
		msix = nullptr;
	}
	if (kick) {
		kick->release();
		kick = nullptr;
	}
	if (lookGate) {
		lookGate->release();
		lookGate = nullptr;
	}
	if (workLoop) {
		workLoop->release();
		workLoop = nullptr;
	}
	releaseMappings();
	if (sharedPipelines) {
		IOFree(sharedPipelines, sizeof(SharedPipelines));
		sharedPipelines = nullptr;
	}
	if (deferredAnswers) {
		IOFree(deferredAnswers, sizeof(DeferredAnswers));
		deferredAnswers = nullptr;
	}
	if (lifecycleWaiters) {
		IOFree(lifecycleWaiters, sizeof(LifecycleWaiter) * kLifecycleWaiters);
		lifecycleWaiters = nullptr;
	}
	if (controlWaiters) {
		IOFree(controlWaiters, sizeof(ControlWaiter) * kControlWaiters);
		controlWaiters = nullptr;
	}
	if (queueTarget) {
		queueTarget->release();
		queueTarget = nullptr;
	}
	if (queueFilterTarget) {
		queueFilterTarget->release();
		queueFilterTarget = nullptr;
	}
	if (releaseTarget) {
		releaseTarget->release();
		releaseTarget = nullptr;
	}
	if (stateLock) {
		IOLockFree(stateLock);
		stateLock = nullptr;
	}
	if (submitLock) {
		IOSimpleLockFree(submitLock);
		submitLock = nullptr;
	}
	if (interruptLock) {
		IOSimpleLockFree(interruptLock);
		interruptLock = nullptr;
	}
	if (queueFilterLock) {
		IOSimpleLockFree(queueFilterLock);
		queueFilterLock = nullptr;
	}
	super::free();
}
