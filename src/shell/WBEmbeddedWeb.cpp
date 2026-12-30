//
//  WBEmbeddedWeb.cpp -- BTCWit Wallet compile-time embedded Web UI resource assembler
//
#include "shell/WBEmbeddedWeb.h"
#include "Base/DStdLib.h"

extern const unsigned char kWBWebIndexHtml[];
extern const unsigned int kWBWebIndexHtmlLen;
extern const unsigned char kWBWebAppCss[];
extern const unsigned int kWBWebAppCssLen;
extern const unsigned char kWBWebCommonJs[];
extern const unsigned int kWBWebCommonJsLen;
extern const unsigned char kWBWebQrDecoderJs[];
extern const unsigned int kWBWebQrDecoderJsLen;
extern const unsigned char kWBWebAppJs[];
extern const unsigned int kWBWebAppJsLen;

namespace
{
DStringA _ReplaceAll(const DStringA& src, DCStr needle, const DStringA& replacement)
{
    if (!needle || needle[0] == '\0' || src.IsEmpty()) return src;
    DInt32 needleLen = (DInt32)DStdLib::strlen(needle);
    DInt32 pos = 0;
    DInt32 found = src.Find(needle, pos);
    if (found < 0) return src;

    DStringA out;
    DInt32 srcLen = src.GetDataLength();
    DCStr base = src.GetStr();
    while (found >= 0)
    {
        if (found > pos) out += DStringA(base + pos, found - pos);
        out += replacement;
        pos = found + needleLen;
        found = src.Find(needle, pos);
    }
    if (pos < srcLen) out += DStringA(base + pos, srcLen - pos);
    return out;
}

DStringA _EscapeClosingTag(const DStringA& body, DCStr closingTagPrefix)
{
    if (body.IsEmpty()) return body;
    DInt32 pos = 0;
    DInt32 found = body.FindNoCase(closingTagPrefix, pos);
    if (found < 0) return body;
    DStringA res;
    DCStr base = body.GetStr();
    DInt32 len = body.GetDataLength();
    while (found >= 0)
    {
        if (found > pos) res += DStringA(base + pos, found - pos);
        res += "<\\/";
        pos = found + 2;
        found = body.FindNoCase(closingTagPrefix, pos);
    }
    if (pos < len) res += DStringA(base + pos, len - pos);
    return res;
}

DStringA _EscapeInlineScript(const DStringA& js)
{
    if (js.IsEmpty()) return js;
    DStringA out = _ReplaceAll(js, "<!--", "<\\!--");
    return _EscapeClosingTag(out, "</script");
}
}  // namespace

namespace WBEmbeddedWeb
{
DStringA BuildIndexHtml()
{
    if (kWBWebIndexHtmlLen == 0) return DStringA();

    DStringA html((DCStr)kWBWebIndexHtml, (DInt32)kWBWebIndexHtmlLen);
    if (kWBWebAppCssLen > 0)
    {
        DStringA rawCss((DCStr)kWBWebAppCss, (DInt32)kWBWebAppCssLen);
        DStringA inlineCss("<style>\n");
        inlineCss += _EscapeClosingTag(rawCss, "</style");
        inlineCss += "\n</style>";
        html = _ReplaceAll(html, "<link rel=\"stylesheet\" href=\"styles/app.css\">", inlineCss);
    }
    if (kWBWebCommonJsLen > 0)
    {
        DStringA rawJs((DCStr)kWBWebCommonJs, (DInt32)kWBWebCommonJsLen);
        DStringA inlineScript("<script>\n");
        inlineScript += _EscapeInlineScript(rawJs);
        inlineScript += "\n</script>";
        html = _ReplaceAll(html, "<script src=\"shared/lp-common.js\"></script>", inlineScript);
    }
    if (kWBWebQrDecoderJsLen > 0)
    {
        DStringA rawQrJs((DCStr)kWBWebQrDecoderJs, (DInt32)kWBWebQrDecoderJsLen);
        DStringA inlineQr("<script>\n");
        inlineQr += _EscapeInlineScript(rawQrJs);
        inlineQr += "\n</script>";
        html = _ReplaceAll(html, "<script src=\"shared/qr-decoder.js\"></script>", inlineQr);
    }
    if (kWBWebAppJsLen > 0)
    {
        DStringA rawAppJs((DCStr)kWBWebAppJs, (DInt32)kWBWebAppJsLen);
        DStringA inlineApp("<script>\n");
        inlineApp += _EscapeInlineScript(rawAppJs);
        inlineApp += "\n</script>";
        html = _ReplaceAll(html, "<script src=\"js/app-bundle.js\"></script>", inlineApp);
    }
    return html;
}
}  // namespace WBEmbeddedWeb
