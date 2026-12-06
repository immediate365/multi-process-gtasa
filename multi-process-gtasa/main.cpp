#define _CRT_SECURE_NO_WARNINGS

#include <Windows.h>
#include "injector/injector.hpp"

struct RsGlobalType
{
	char * AppName;
	int MaximumWidth;
	int MaximumHeight;
	int frameLimit;
	int quit;
	int ps;
};

DWORD _EAX;
void __declspec(naked) AllowMouseMovement()
{
	_asm
	{
		mov _EAX, eax
		mov eax, dword ptr ds : [0x8D621C]
		cmp eax, 0
		jne label1
		mov eax, _EAX
		ret

		label1 :
		mov eax, _EAX
		mov _EAX, 0x7453F0
		jmp _EAX
	}
}

// Stands in for the game's IsAlreadyRunning(): always report no other instance
BOOL NotAlreadyRunning()
{
	return FALSE;
}

static bool IsInsideGameModule(uintptr_t address)
{
	const auto base = reinterpret_cast<uintptr_t>(GetModuleHandleA(0));
	const auto dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(base);
	const auto nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(base + dos->e_lfanew);
	return address >= base && address < base + nt->OptionalHeader.SizeOfImage;
}

// Disable the "only one gtasa instance" check so we can run more than one.
// 0x74872D is: call IsAlreadyRunning (5 bytes) followed by the 4-byte test/jump that quits.
// SilentPatch also hooks this call, so we must leave a valid call there instead of NOPing it.
static void DisableSingleInstanceCheck()
{
	const uintptr_t callSite = 0x74872D;

	if (*reinterpret_cast<uint8_t *>(callSite) == 0xE8)
	{
		const uintptr_t target = callSite + 5 + *reinterpret_cast<int32_t *>(callSite + 1);
		if (IsInsideGameModule(target))
		{
			// Call is untouched (we loaded before SilentPatch): point it at our stub.
			// SilentPatch will later read the call, chain to our stub, and apply all its fixes.
			injector::MakeCALL(callSite, NotAlreadyRunning, true);
			return;
		}

		// Another mod (SilentPatch) already redirected the call: keep its hook
		// running and only remove the test/jump that would quit the game.
		injector::MakeNOP(callSite + 5, 4, true);
		return;
	}

	// Unknown code at the call site: fall back to the old behaviour
	injector::MakeNOP(callSite, 9, true);
}

void EnableMultiProcess()
{
	if (GetModuleHandleA(0) == (HMODULE)0x400000
		&& !IsBadReadPtr((const void *)0x4028A2, 4)
		&& *reinterpret_cast<DWORD *>(0x4028A2) == 0xE1FB058D)
	{
		DisableSingleInstanceCheck();

		// Make the CdStream semaphore unnamed so instances don't share it.
		// Writes "push 0; nop; nop; nop", byte-identical to SilentPatch's patch,
		// so the result is the same whichever mod loads first.
		const uint8_t unnamedSemaphore[] = { 0x6A, 0x00, 0x90, 0x90, 0x90 };
		injector::WriteMemoryRaw(0x406945, (void *)unnamedSemaphore, sizeof(unnamedSemaphore), true);

		// Disable menu after Alt+Tab
		injector::WriteMemory<uint8_t>(0x53BC78, 0x00, true);

		// Allow Alt+Tab'ing without pausing
		injector::MakeNOP(0x748A8D, 6, true);
		injector::MakeJMP(0x6194A0, AllowMouseMovement, true);
	}
}

BOOL APIENTRY DllMain(HMODULE hModule,
	DWORD  ul_reason_for_call,
	LPVOID lpReserved
)
{
	switch (ul_reason_for_call)
	{
	case DLL_PROCESS_ATTACH:
	{
		DisableThreadLibraryCalls(hModule);
		EnableMultiProcess();
	}
	break;
	case DLL_THREAD_ATTACH:
	case DLL_THREAD_DETACH:
	case DLL_PROCESS_DETACH:
		break;
	}
	return TRUE;
}

