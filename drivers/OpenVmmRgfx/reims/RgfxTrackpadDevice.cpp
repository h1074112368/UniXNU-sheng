/*
 * RgfxTrackpadDevice: the guest's own trackpad, which TOUCHES puts fingers on
 * (RgfxTrackpadDevice.hpp).
 */

#include "RgfxTrackpadDevice.hpp"

#include <IOKit/IOLib.h>
#include <IOKit/hid/IOHIDKeys.h>
#include <IOKit/hid/IOHIDUsageTables.h>

OSDefineMetaClassAndFinalStructors(RgfxTrackpadDevice, IOHIDDevice);

// The guest's clock, in microseconds.
static uint64_t nowUs()
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000;
}

RgfxTrackpadDevice *RgfxTrackpadDevice::withProvider(IOService *provider)
{
	RgfxTrackpadDevice *device = OSTypeAlloc(RgfxTrackpadDevice);
	if (!device)
		return nullptr;
	device->reportLoop = nullptr;
	device->timer = nullptr;
	device->reportBuffer = nullptr;
	device->lock = nullptr;
	device->features = {};
	device->taken = false;
	device->fingers = {};
	if (!device->init(nullptr)) {
		device->release();
		return nullptr;
	}
	device->lock = IOLockAlloc();
	device->reportBuffer =
	    IOBufferMemoryDescriptor::withCapacity(kRgfxTrackpadReportMax, kIODirectionOutIn);
	device->reportLoop = IOWorkLoop::workLoop();
	device->timer = IOTimerEventSource::timerEventSource(device, sendAtTime);
	if (device->timer && (!device->reportLoop ||
	                      device->reportLoop->addEventSource(device->timer) != kIOReturnSuccess)) {
		device->timer->release();
		device->timer = nullptr;
	}
	if (!device->lock || !device->reportBuffer || !device->timer || !device->attach(provider)) {
		device->end();
		device->release();
		return nullptr;
	}
	if (!device->start(provider)) {
		device->detach(provider);
		device->end();
		device->release();
		return nullptr;
	}
	return device;
}

IOWorkLoop *RgfxTrackpadDevice::getWorkLoop() const
{
	return reportLoop;
}

void RgfxTrackpadDevice::end()
{
	if (!timer)
		return;
	timer->cancelTimeout();
	// Waits for its action.
	reportLoop->removeEventSource(timer);
	timer->release();
	timer = nullptr;
}

void RgfxTrackpadDevice::send()
{
	RgfxTrackpadReport report;
	while (fingers.next(nowUs(), &report)) {
		reportBuffer->setLength(report.size);
		reportBuffer->writeBytes(0, report.bytes, report.size);
		handleReport(reportBuffer, kIOHIDReportTypeInput, 0);
	}
	if (fingers.has())
		timer->setTimeoutUS(fingers.in(nowUs()));
}

void RgfxTrackpadDevice::sendAtTime(OSObject *owner, IOTimerEventSource *)
{
	static_cast<RgfxTrackpadDevice *>(owner)->send();
}

IOReturn RgfxTrackpadDevice::putInGate(OSObject *owner, void *touched, void *, void *, void *)
{
	auto *me = static_cast<RgfxTrackpadDevice *>(owner);
	if (touched)
		me->fingers.take(*static_cast<const RgfxTouched *>(touched));
	else
		me->fingers.lift();
	me->send();
	return kIOReturnSuccess;
}

void RgfxTrackpadDevice::put(const RgfxTouched &touched)
{
	if (isTaken())
		reportLoop->runAction(putInGate, this, const_cast<RgfxTouched *>(&touched));
}

void RgfxTrackpadDevice::lift()
{
	reportLoop->runAction(putInGate, this);
}

IOReturn RgfxTrackpadDevice::getReport(IOMemoryDescriptor *report, IOHIDReportType type,
                                       IOOptionBits options)
{
	if (!report || type != kIOHIDReportTypeFeature)
		return kIOReturnUnsupported;
	const uint8_t *answer = nullptr;
	uint8_t bytes[kRgfxTrackpadFeatureMax];
	IOLockLock(lock);
	size_t size = features.get(static_cast<uint8_t>(options & 0xff), &answer);
	if (size > sizeof(bytes))
		size = sizeof(bytes);
	for (size_t i = 0; i < size; i++)
		bytes[i] = answer[i];
	IOLockUnlock(lock);
	static uint32_t getLogged = 0;
	if (__atomic_fetch_add(&getLogged, 1u, __ATOMIC_RELAXED) < 8)
		IOLog("RgfxTrackpadDevice: getReport id %u -> %zu bytes\n", static_cast<unsigned>(options & 0xff), size);
	if (!size)
		return kIOReturnUnsupported;
	if (size > report->getLength())
		size = report->getLength();
	return report->writeBytes(0, bytes, size) == size ? kIOReturnSuccess : kIOReturnError;
}

IOReturn RgfxTrackpadDevice::setReport(IOMemoryDescriptor *report, IOHIDReportType type,
                                       IOOptionBits)
{
	uint8_t bytes[2] = {};
	if (!report || type != kIOHIDReportTypeFeature)
		return kIOReturnUnsupported;
	const size_t size = report->readBytes(0, bytes, sizeof(bytes));
	IOLockLock(lock);
	const bool takes = features.set(bytes, size);
	IOLockUnlock(lock);
	static uint32_t setLogged = 0;
	if (__atomic_fetch_add(&setLogged, 1u, __ATOMIC_RELAXED) < 8)
		IOLog("RgfxTrackpadDevice: setReport id %u size %zu takes %d\n", static_cast<unsigned>(bytes[0]), size,
		      takes ? 1 : 0);
	if (takes) {
		static uint32_t toldLogged = 0;
		if (__atomic_exchange_n(&toldLogged, 1u, __ATOMIC_ACQ_REL) == 0)
			IOLog("RgfxTrackpadDevice: the driver takes the fingers\n");
		__atomic_store_n(&taken, true, __ATOMIC_RELEASE);
	}
	return kIOReturnSuccess;
}

IOReturn RgfxTrackpadDevice::newReportDescriptor(IOMemoryDescriptor **descriptor) const
{
	IOBufferMemoryDescriptor *buffer = IOBufferMemoryDescriptor::withBytes(
	    kRgfxTrackpadReportDescriptor, sizeof(kRgfxTrackpadReportDescriptor), kIODirectionOutIn);
	if (!buffer)
		return kIOReturnNoResources;
	*descriptor = buffer;
	return kIOReturnSuccess;
}

OSString *RgfxTrackpadDevice::newTransportString() const
{
	return OSString::withCString(kIOHIDTransportUSBValue);
}

OSString *RgfxTrackpadDevice::newManufacturerString() const
{
	return OSString::withCString("Reims vGPU");
}

OSString *RgfxTrackpadDevice::newProductString() const
{
	return OSString::withCString("Reims vGPU Trackpad");
}

OSNumber *RgfxTrackpadDevice::newVendorIDNumber() const
{
	return OSNumber::withNumber(static_cast<unsigned long long>(kRgfxTrackpadVendor), 32);
}

OSNumber *RgfxTrackpadDevice::newProductIDNumber() const
{
	return OSNumber::withNumber(static_cast<unsigned long long>(kRgfxTrackpadProduct), 32);
}

OSNumber *RgfxTrackpadDevice::newPrimaryUsageNumber() const
{
	return OSNumber::withNumber(static_cast<unsigned long long>(kHIDUsage_GD_Mouse), 32);
}

OSNumber *RgfxTrackpadDevice::newPrimaryUsagePageNumber() const
{
	return OSNumber::withNumber(static_cast<unsigned long long>(kHIDPage_GenericDesktop), 32);
}

bool RgfxTrackpadDevice::willTerminate(IOService *provider, IOOptionBits options)
{
	return IOHIDDevice::willTerminate(provider, options);
}

bool RgfxTrackpadDevice::didTerminate(IOService *provider, IOOptionBits options, bool *defer)
{
	return IOHIDDevice::didTerminate(provider, options, defer);
}

IOReturn RgfxTrackpadDevice::updateElementValues(IOHIDElementCookie *cookies, UInt32 cookieCount,
                                                 IOOptionBits options, UInt32 completionTimeout,
                                                 IOHIDCompletion *completion,
                                                 IOBufferMemoryDescriptor *elementData)
{
	return IOHIDDevice::updateElementValues(cookies, cookieCount, options, completionTimeout,
	                                        completion, elementData);
}

IOReturn RgfxTrackpadDevice::postElementValues(IOHIDElementCookie *cookies, UInt32 cookieCount,
                                               IOOptionBits options, UInt32 completionTimeout,
                                               IOHIDCompletion *completion)
{
	return IOHIDDevice::postElementValues(cookies, cookieCount, options, completionTimeout,
	                                      completion);
}

void RgfxTrackpadDevice::free()
{
	if (reportBuffer) {
		reportBuffer->release();
		reportBuffer = nullptr;
	}
	if (lock) {
		IOLockFree(lock);
		lock = nullptr;
	}
	// The class lets its own hold on the loop go in its free, and the loop's end comes after it.
	IOWorkLoop *loop = reportLoop;
	IOHIDDevice::free();
	if (loop)
		loop->release();
}

// The bridge ReimsGraphics (compiled without IOHIDFamily's headers) calls: the trackpad device made on
// the framebuffer's thread call, and the operations the framebuffer asks of it (ReimsGraphics.cpp).
extern "C" RgfxTrackpadDevice *rgfxTrackpadMake(IOService *provider)
{
	return RgfxTrackpadDevice::withProvider(provider);
}

extern "C" void rgfxTrackpadPut(RgfxTrackpadDevice *trackpad, const RgfxTouched *touched)
{
	trackpad->put(*touched);
}

extern "C" bool rgfxTrackpadTaken(const RgfxTrackpadDevice *trackpad)
{
	return trackpad->isTaken();
}

extern "C" void rgfxTrackpadEnd(RgfxTrackpadDevice *trackpad)
{
	trackpad->end();
	trackpad->terminate();
	trackpad->release();
}
