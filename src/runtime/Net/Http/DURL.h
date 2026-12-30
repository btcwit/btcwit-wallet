//
//  DURL.h
//
//  Created by BTCWit Contributors on 07/25/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DVector.h"
#include "Data/Serialize/DData.h"


// <scheme>://<user>:<password>@<host>:<port>/<path>;<params>?<query>#<flag>

enum DURL_PART_DataInfo
{
    DURL_PART_SCHEME = 1,
    DURL_PART_USER = 2,
    DURL_PART_PASSWORD = 3,
    DURL_PART_HOST = 4,
    DURL_PART_PORT = 5,
    DURL_PART_PATH = 6,
    DURL_PART_PARAMS = 7,
    DURL_PART_QUERY = 8,
    DURL_PART_FLAG = 9,
};

class DAPI DURL
{
public:
    static DData* ParseURL(DStringA strURL);
    static DStringA MakeURL(DData* pURLData);

    // 主机名 IDN → ASCII (ACE/"xn--" punycode)。委托 DIDN::ToASCII: 纯 ASCII 主机原样返回,
    // 含非 ASCII (国际化域名) 的转成可查 DNS / 建连的 punycode 形式。连接前对 host 调用。
    static DStringA HostToASCII(const DStringA& host);

    static DStrPairArray* ParseQuery(DStringA strQuery);

    static DVoid URLEncode(DStringA& strPath);
    static DVoid URLDecode(DStringA& strPath);

private:
    D_DISALLOW_ALL_DEFAULT(DURL);
};
