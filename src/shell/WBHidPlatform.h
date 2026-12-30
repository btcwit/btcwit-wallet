//
//  WBHidPlatform.h —— 跨平台 USB HID 硬件钱包传输工厂 (Win: hid.dll+setupapi.dll / Mac: IOKit / Linux: /dev/hidraw*)
//
#pragma once

#include "btc/DBtcHwi.h"

IDBtcHidTransport* WBGetPlatformHidTransport();
