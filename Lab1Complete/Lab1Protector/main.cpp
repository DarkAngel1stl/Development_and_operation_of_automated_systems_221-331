#include <Windows.h>
#include <iostream>

int main() {
	STARTUPINFO si;
	PROCESS_INFORMATION pi;
	ZeroMemory(&si, sizeof(si));
	si.cb = sizeof(si);
	ZeroMemory(&pi, sizeof(pi));

	wchar_t cmdLine[] = L"D:\\Project\\Lab1\\build\\Desktop_Qt_6_10_2_MSVC2022_64bit-Debug\\Lab1.exe";
	wchar_t workingDir[] = L"D:\\Project\\Lab1\\build\\Desktop_Qt_6_10_2_MSVC2022_64bit-Debug\\";

	if (CreateProcess(
		cmdLine, NULL,
		NULL, NULL,
		TRUE, NULL,
		NULL, workingDir,
		&si, &pi)) {
		std::cout << " *** CreateProcessW() success!" << std::endl;
		std::cout << " *** CreateProcessW() pid = " << std::dec << pi.dwProcessId << std::endl;
	}
	else {
		std::cout << "***CreateProcessW() FAILED" << std::endl;
	}

	bool isAttached = DebugActiveProcess(pi.dwProcessId);
	if (!isAttached) {
		DWORD lastError = GetLastError();
		std::cout << std::hex << " *** DebugActiveProcess() FAILED, GetLastError() =" << lastError << std::endl;
	}
	else {
		std::cout << " *** DebugActiveProcess() success!" << std::endl;
	}

	DEBUG_EVENT debugEvent;
	while (true) {
		bool result1 = WaitForDebugEvent(&debugEvent, INFINITE);
		bool result2 = ContinueDebugEvent(debugEvent.dwProcessId, debugEvent.dwThreadId, DBG_CONTINUE);
	}

	return 0;
}

