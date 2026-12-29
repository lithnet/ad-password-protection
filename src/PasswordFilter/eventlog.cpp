#include "stdafx.h"
#include "eventlog.h"
#include <vector>
#include <fstream>
#include <Shlwapi.h>
#include "messages.h"
#include <mutex>

std::atomic<HANDLE> eventlog::hlog{ NULL };
std::mutex eventlog::lock;

eventlog::eventlog()
= default;

eventlog::~eventlog()
{
	const HANDLE current = hlog.exchange(NULL, std::memory_order_acq_rel);
	if (current != NULL)
	{
		DeregisterEventSource(current);
	}
}

void eventlog::init() noexcept
{
	try
	{
		int count = 0;

		while (getHandle() == NULL)
		{
			if (count > 30)
			{
				OutputDebugStringA("Event log initialization error\r\nCould not obtain a handle to the event log service\r\n");
				break;
			}

			Sleep(1000);
			count++;
		}

		const HANDLE current = hlog.load(std::memory_order_acquire);
		if (current != NULL)
		{
			ReportEventW(current, EVENTLOG_INFORMATION_TYPE, 0, MSG_AGENT_INITIALIZED, NULL, 0, 0, NULL, NULL);
		}
	}
	catch (std::exception const& e)
	{
		OutputDebugStringA("Event log initialization error\r\n");
		if (e.what() != nullptr)
		{
			OutputDebugStringA(e.what());
			OutputDebugStringA("\r\n");
		}
	}
	catch (...)
	{
		OutputDebugStringA("Event log initialization error\r\nNo exception information was available\r\n");
	}
}

void eventlog::writeToFileLog(const std::string& message)
{
	std::ofstream outfile;
	const LPCWSTR sourcepath = L"%windir%\\logs\\lpp.log";

	const int bufSize = ExpandEnvironmentStrings(sourcepath, NULL, 0);

	if (bufSize == 0)
	{
		// error
		return;
	}

	std::vector<wchar_t> buf(bufSize);
	const int result = ExpandEnvironmentStrings(sourcepath, &buf[0], bufSize);

	if (bufSize == 0 || result != bufSize)
	{
		// error
		return;
	}

	outfile.open(buf.data(), std::ios_base::app);
	outfile << message;
	outfile.close();
}

void eventlog::writeToFileLog(const std::wstring& message)
{
	std::wofstream outfile;
	const LPCWSTR sourcepath = L"%windir%\\logs\\lpp.log";

	const int bufSize = ExpandEnvironmentStrings(sourcepath, NULL, 0);

	if (bufSize == 0)
	{
		// error
		return;
	}

	std::vector<wchar_t> buf(bufSize);
	const int result = ExpandEnvironmentStrings(sourcepath, &buf[0], bufSize);

	if (bufSize == 0 || result != bufSize)
	{
		// error
		return;
	}

	outfile.open(buf.data(), std::ios_base::app);
	outfile << message;
	outfile.close();
}

HANDLE eventlog::getHandle() noexcept
{
	HANDLE current = eventlog::hlog.load(std::memory_order_acquire);
	if (current == NULL)
	{
		try
		{
			std::lock_guard<std::mutex> guard(lock);
			current = eventlog::hlog.load(std::memory_order_relaxed);

			if (current == NULL)
			{
				current = RegisterEventSource(NULL, L"LithnetPasswordProtection");

				if (current != NULL)
				{
					eventlog::hlog.store(current, std::memory_order_release);
				}
				else
				{
					const DWORD lastError = GetLastError();
					const std::wstring message = L"Could not register event source LithnetPasswordProtection: " + std::to_wstring(lastError) + L"\r\n";
					writeToFileLog(message);
				}
			}
		}
		catch (...)
		{
			// Never allow logging fallback allocation or mutex errors to escape into LSASS.
		}
	}

	return current;
}

void eventlog::logw(const WORD &severity, const DWORD &eventID, const int argCount, ...) noexcept
{
	LPCWSTR insertStrings[MaxInsertStrings] = {};
	const int clampedCount = argCount < 0 ? 0 : (argCount > MaxInsertStrings ? MaxInsertStrings : argCount);

	if (clampedCount > 0)
	{
		va_list arglist;
		va_start(arglist, argCount);

		for (int i = 0; i < clampedCount; i++)
		{
			insertStrings[i] = va_arg(arglist, LPCWSTR);
		}

		va_end(arglist);
	}

	const HANDLE hevent = getHandle();

	if (hevent != NULL)
	{
		ReportEventW(hevent, severity, 0, eventID, NULL, static_cast<WORD>(clampedCount), 0, clampedCount > 0 ? insertStrings : NULL, NULL);
	}
}

void eventlog::log(const WORD &severity, const DWORD &eventID, const int argCount, ...) noexcept
{
	LPCSTR insertStrings[MaxInsertStrings] = {};
	const int clampedCount = argCount < 0 ? 0 : (argCount > MaxInsertStrings ? MaxInsertStrings : argCount);

	if (clampedCount > 0)
	{
		va_list arglist;
		va_start(arglist, argCount);

		for (int i = 0; i < clampedCount; i++)
		{
			insertStrings[i] = va_arg(arglist, LPCSTR);
		}

		va_end(arglist);
	}

	const HANDLE hevent = getHandle();

	if (hevent != NULL)
	{
		ReportEventA(hevent, severity, 0, eventID, NULL, static_cast<WORD>(clampedCount), 0, clampedCount > 0 ? insertStrings : NULL, NULL);
	}
}
