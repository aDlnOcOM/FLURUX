#pragma once
#include <psapi.h>
#include <cstring>

// The adaptive slot has 8 command/status bytes and two write-only snapshots.
// Each snapshot is published exactly once before its matching ready/done event.
#pragma pack(push, 4)
struct EngineSample {
    DWORD tag, elapsed_ms;
    ULONGLONG cpu_100ns;
    DWORD peak_kib;
    ULONGLONG reads;
};
#pragma pack(pop)
static_assert(sizeof(EngineSample)==28 && 8 + 2*sizeof(EngineSample)==64);

inline ULONGLONG file_ticks(const FILETIME& value) noexcept {
    return (static_cast<ULONGLONG>(value.dwHighDateTime)<<32) | value.dwLowDateTime;
}

inline void sample_engine(HANDLE process,ULONGLONG start,volatile LONG* output) noexcept {
    if(!output)return;
    FILETIME created{},exited{},kernel{},user{};
    IO_COUNTERS io{};
    PROCESS_MEMORY_COUNTERS memory{};
    const auto elapsed=GetTickCount64()-start;
    if(elapsed>MAXDWORD || !GetProcessTimes(process,&created,&exited,&kernel,&user)
       || !GetProcessIoCounters(process,&io)
       || !K32GetProcessMemoryInfo(process,&memory,sizeof(memory)))return;
    const EngineSample snapshot{0x31584c46,static_cast<DWORD>(elapsed),
        file_ticks(kernel)+file_ticks(user),static_cast<DWORD>(memory.PeakWorkingSetSize/1024),
        io.ReadOperationCount};
    std::memcpy(const_cast<LONG*>(output),&snapshot,sizeof(snapshot));
}
