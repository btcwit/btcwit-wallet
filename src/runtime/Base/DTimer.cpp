//
//  DTimer.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DTimer.h"
#include "Base/DAPI_Native.h"
#include "Base/DStdLib.h"

namespace
{
enum DTimerSlotState : DByte
{
    DTIMER_SLOT_UNUSED = 0,
    DTIMER_SLOT_RUNNING = 1,
    DTIMER_SLOT_STOPPED = 2
};
}  // namespace

DUInt64 DTimer::overhead = 0;
DUInt64 DTimer::cpuspeed100 = 0;

DTimer::DTimer()
{
    Reset();
}

DVoid DTimer::Reset()
{
    DStdLib::memset(m_startNs, 0, sizeof(m_startNs));
    DStdLib::memset(m_elapsedNs, 0, sizeof(m_elapsedNs));
    DStdLib::memset(m_state, 0, sizeof(m_state));
    DStdLib::memset(m_desc, 0, sizeof(m_desc));
}

DVoid DTimer::ResetSlot(DInt32 index)
{
    if (index < 0 || index >= DTIMER_SLOTS) return;
    m_startNs[index] = 0;
    m_elapsedNs[index] = 0;
    m_state[index] = DTIMER_SLOT_UNUSED;
    m_desc[index][0] = 0;
}

DVoid DTimer::Start(DInt32 index, DCStr desc)
{
    if (index < 0 || index >= DTIMER_SLOTS) return;
    if (desc != NULL && desc[0] != 0)
    {
        DStdLib::strncpy(m_desc[index], desc, DTIMER_DESC_MAX - 1);
        m_desc[index][DTIMER_DESC_MAX - 1] = 0;
    }
    else
    {
        m_desc[index][0] = 0;
    }
    m_state[index] = DTIMER_SLOT_RUNNING;
    m_startNs[index] = GetCycleCount();
}

DUInt64 DTimer::Stop(DInt32 index)
{
    if (index < 0 || index >= DTIMER_SLOTS) return 0;
    if (m_state[index] != DTIMER_SLOT_RUNNING) return 0;

    DUInt64 now = GetCycleCount();
    DUInt64 diff = (now > m_startNs[index]) ? (now - m_startNs[index]) : 0ULL;
    DUInt64 ov = DTimer::overhead;
    m_elapsedNs[index] = (diff > ov) ? (diff - ov) : 0ULL;
    m_state[index] = DTIMER_SLOT_STOPPED;
    return m_elapsedNs[index];
}

DUInt64 DTimer::GetRes(DInt32 index) const
{
    if (index < 0 || index >= DTIMER_SLOTS) return 0;
    if (m_state[index] != DTIMER_SLOT_STOPPED) return 0;
    return m_elapsedNs[index];
}

// GetCycleCount 已是纳秒；下列换算跨平台一致。
DUInt64 DTimer::ClockToNSecond(DUInt64 t)
{
    return t;
}
DUInt64 DTimer::ClockToUSecond(DUInt64 t)
{
    return t / 1000ULL;
}
DUInt64 DTimer::ClockToMSecond(DUInt64 t)
{
    return t / 1000000ULL;
}

DVoid DTimer::Output(DInt32 index, DTimeUnit unit) const
{
    DStringA str = GetOutputString(index, unit);
    str.Print();
}

DStringA DTimer::GetOutputString(DInt32 index, DTimeUnit unit) const
{
    DStringA strRet;
    if (index < 0 || index >= DTIMER_SLOTS) return strRet;
    const DBool hasDesc = (m_desc[index][0] != 0);
    const DCStr descPtr = m_desc[index];
    const DUInt64 elapsed = (m_state[index] == DTIMER_SLOT_STOPPED) ? m_elapsedNs[index] : 0ULL;
    DInt64 c = 0;
    if (unit == DTIME_IN_CLOCK)
    {
        if (hasDesc)
            strRet.Format("%s\tUsing %llu clocks\n", descPtr, elapsed);
        else
            strRet.Format("Slot %d\tUsing %llu clocks\n", index, elapsed);
    }
    else if (unit == DTIME_IN_NS)
    {
        if (hasDesc)
            strRet.Format("%s\tUsing %llu ns\n", descPtr, ClockToNSecond(elapsed));
        else
            strRet.Format("Slot %d\tUsing %llu ns\n", index, ClockToNSecond(elapsed));
    }
    else if (unit == DTIME_IN_US)
    {
        if (hasDesc)
            strRet.Format("%s\tUsing %llu us\n", descPtr, ClockToUSecond(elapsed));
        else
            strRet.Format("Slot %d\tUsing %llu us\n", index, ClockToUSecond(elapsed));
    }
    else if (unit == DTIME_IN_MS)
    {
        c = (DInt64)ClockToUSecond(elapsed);
        if (hasDesc)
            strRet.Format("%s\tUsing %lld.%03lld ms\n", descPtr, c / 1000, c % 1000);
        else
            strRet.Format("Slot %d\tUsing %lld.%03lld ms\n", index, c / 1000, c % 1000);
    }
    else if (unit == DTIME_IN_SEC)
    {
        c = (DInt64)ClockToUSecond(elapsed);
        if (hasDesc)
            strRet.Format("%s\tUsing %lld.%06lld s\n", descPtr, c / 1000000, c % 1000000);
        else
            strRet.Format("Slot %d\tUsing %lld.%06lld s\n", index, c / 1000000, c % 1000000);
    }
    return strRet;
}

DStringA DTimer::GetOutputAllString(DTimeUnit unit) const
{
    DStringA strRet;
    for (DInt32 i = 0; i < DTIMER_SLOTS; i++)
    {
        if (m_state[i] == DTIMER_SLOT_STOPPED)
        {
            strRet += GetOutputString(i, unit);
        }
    }
    return strRet;
}

DVoid DTimer::OutputAll(DTimeUnit unit) const
{
    for (DInt32 i = 0; i < DTIMER_SLOTS; i++)
    {
        if (m_state[i] == DTIMER_SLOT_STOPPED)
        {
            Output(i, unit);
        }
    }
}

DUInt64 DTimer::GetCycleCount() const
{
    return DBaseAPI::MonotonicNs();
}

DVoid DTimer::SleepSec(DUInt32 second)
{
    DBaseAPI::SleepSec(second);
}

// ----------------------------------------------------------------------------
// DScopedTimer
// ----------------------------------------------------------------------------

DScopedTimer::DScopedTimer(DTimer& timer, DInt32 slot, DCStr desc)
    : m_timer(&timer), m_outElapsedNs(NULL), m_startNs(0), m_elapsedNs(0), m_slot(slot), m_stopped(false)
{
    m_startNs = DBaseAPI::MonotonicNs();
    m_timer->Start(m_slot, desc);
}

DScopedTimer::DScopedTimer(DUInt64* outElapsedNs)
    : m_timer(NULL),
      m_outElapsedNs(outElapsedNs),
      m_startNs(DBaseAPI::MonotonicNs()),
      m_elapsedNs(0),
      m_slot(-1),
      m_stopped(false)
{
}

DScopedTimer::~DScopedTimer()
{
    if (!m_stopped)
    {
        Stop();
    }
}

DUInt64 DScopedTimer::Stop()
{
    if (m_stopped) return m_elapsedNs;
    m_stopped = true;
    if (m_timer != NULL)
    {
        m_elapsedNs = m_timer->Stop(m_slot);
    }
    else
    {
        DUInt64 now = DBaseAPI::MonotonicNs();
        m_elapsedNs = (now > m_startNs) ? (now - m_startNs) : 0ULL;
    }
    if (m_outElapsedNs != NULL)
    {
        *m_outElapsedNs = m_elapsedNs;
    }
    return m_elapsedNs;
}

DUInt64 DScopedTimer::ElapsedNs() const
{
    if (m_stopped) return m_elapsedNs;
    DUInt64 now = DBaseAPI::MonotonicNs();
    return (now > m_startNs) ? (now - m_startNs) : 0ULL;
}
