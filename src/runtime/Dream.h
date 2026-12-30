//
//  Dream.h
//
//  Created by BTCWit Contributors on 29/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
#pragma once

#include "DTypes.h"

// Base
#include "Base/DTest.h"
#include "Base/DAPI.h"
#include "Base/DError.h"
#include "Base/DTimer.h"
#include "Base/DProcess.h"
#include "Base/DThread.h"
#include "Base/DTime.h"
#include "Base/DAllocator.h"
#include "Base/DMemAlloc.h"
#include "Base/DBuffer.h"
#include "Base/DBitStream.h"
#include "Base/DMath.h"
#include "Base/DFloatKit.h"
#include "Base/DUTF8.h"
#include "Base/DUTF16.h"
#include "Base/DStrFmt.h"
#include "Base/DStdLib.h"
#include "Base/DString.h"
#include "Base/DFile.h"
#include "Base/DPath.h"
#include "Base/DLog.h"
#include "Base/DList.h"
#include "Base/DVector.h"
#include "Base/DMisc.h"

// Data
#include "Data/Array/DArray.h"
#include "Data/Serialize/DData.h"
#include "Data/Serialize/DJson.h"
#include "Data/Map/DMap.h"

// Component
#include "Component/DFileMgr.h"

// Net
#include "Net/Base/DNet.h"
#include "Net/Base/DIP.h"
#include "Net/Base/DIPv6.h"
#include "Net/Socket/DTCP.h"
#include "Net/Protocol/DDNS.h"

// Codec
#include "Codec/Compress/DDeflate.h"

// Crypt
#include "Crypt/Cipher/Sym/DSymCrypt.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Cipher/Asym/DASymCrypt.h"
#include "Crypt/X509/DOID.h"

// Math
#include "Math/BigNum/DBigNumHD.h"


class DAPI Dream
{
public:
    static DCStr GetVersion();
    static DUInt32 GetVersionNumber();

    // bit0: DREAM_DEBUG
    // bit1: TARGET_64BIT
    // bit2: BUILD_FOR_WINDOWS
    // bit3: BUILD_FOR_IOS
    // bit4: BUILD_FOR_ANDROID
    // bit5: BUILD_FOR_MAC
    // bit6: BUILD_FOR_LINUX
    static DUInt32 GetCompileFlags();

    static DVoid PrintConfig();
    static DVoid PrintTypes();

public:
    static DVoid Init();
    static DVoid Uninit();
};
