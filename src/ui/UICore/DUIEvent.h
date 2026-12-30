//
//  DUIEvent.h
//
//  统一事件结构 — 跨平台 raw event. 各 backend (Win/X11/Cocoa/Android) 把
//  原生事件填进 DUIEvent, 上层 UI framework 走同一套.
//

#pragma once

#include "DUITypes.h"
#include "Base/DString.h"


struct DUIEvent
{
    DUIEventType type;

    // Mouse 事件: x/y 是 client-area 坐标 (left-top origin).
    // KEY 事件: x/y=0.
    // RESIZE: x/y=0; width/height 是新尺寸.
    // FILE_DROP: x/y 是 drop 点 client coords.
    DInt32 x;
    DInt32 y;
    DInt32 width;
    DInt32 height;

    // MOUSE_DOWN/UP: button = DUIMouseButton (single bit).
    // MOUSE_MOVE: button = 当前按住的 button bitmask.
    // KEY_DOWN/UP: button = DUIKeyCode.
    DInt32 button;

    // Modifier bitmask (DUIModifier). 所有 input 事件都填.
    DInt32 modifiers;

    // MOUSE_WHEEL: 120 = 一格 (跟 Win 一致); 正=向上滚. 精密触摸板会给
    // 小步增量 (30 / 60 之类), 不要强行 / 120 量化, smooth scrolling 用.
    DInt32 wheelDelta;

    // MOUSE_WHEEL: 横向滚轮 (Win WM_MOUSEHWHEEL / Mac NSScrollWheel 横向
    // 分量). 正=向右滚. 没横滚 / 老鼠标时 = 0.
    DInt32 wheelDeltaX;

    // CHAR 事件: Unicode codepoint (含 surrogate-pair-合并后的 BMP+ codepoint).
    DUInt32 charCode;

    // TOUCH 事件: touch id (区分多指).
    DInt32 touchId;

    // FILE_DROP 事件: 拖入文件的绝对路径 (UTF-8). 多文件一次拖入会 push
    // 多条事件 (每条带一个 path). OPEN_FILE 同样: 系统要打开的文件路径.
    DStringA path;

    DUIEvent()
        : type(DUI_EVT_NONE),
          x(0),
          y(0),
          width(0),
          height(0),
          button(0),
          modifiers(0),
          wheelDelta(0),
          wheelDeltaX(0),
          charCode(0),
          touchId(0)
    {
    }
};
