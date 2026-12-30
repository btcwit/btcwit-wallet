//
//  WBEmbeddedWeb.h -- BTCWit Wallet compile-time embedded Web UI resource assembler
//
#pragma once

#include "Base/DString.h"

namespace WBEmbeddedWeb
{
// Assemble compile-time embedded index.html and shared/lp-common.js in memory into a single HTML page
// for DWebView::LoadHTML so release builds do not require exposing an external web/ directory.
DStringA BuildIndexHtml();
}  // namespace WBEmbeddedWeb
