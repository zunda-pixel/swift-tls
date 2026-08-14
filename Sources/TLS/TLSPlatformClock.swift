#if canImport(WASILibc)
import NetworkingWASI
typealias TLSPlatformWallClock = WASIWallClock
#else
import NetworkingPOSIX
typealias TLSPlatformWallClock = POSIXWallClock
#endif
