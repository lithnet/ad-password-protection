#include "stdafx.h"
#include "filter.h"
#include "utils.h"
#include "registry.h"
#include "eventlog.h"
#include "messages.h"
#include "passwordevaluator.h"
#include "SecureArrayT.h"
#include <system_error>

namespace
{
	DWORD WINAPI InitEventLogThreadProc(LPVOID) noexcept
	{
		eventlog::init();
		return 0;
	}

	DWORD GetRootRegDwordNoThrow(LPCWSTR valueName, DWORD defaultValue) noexcept
	{
		DWORD value = 0;
		DWORD bufferSize = sizeof(DWORD);

		if (RegGetValueW(HKEY_LOCAL_MACHINE, REG_BASE_POLICY_KEY, valueName, RRF_RT_DWORD, nullptr, &value, &bufferSize) == ERROR_SUCCESS)
		{
			return value;
		}

		bufferSize = sizeof(DWORD);
		if (RegGetValueW(HKEY_LOCAL_MACHINE, REG_BASE_SETTINGS_KEY, valueName, RRF_RT_DWORD, nullptr, &value, &bufferSize) == ERROR_SUCCESS)
		{
			return value;
		}

		return defaultValue;
	}
}

extern "C" __declspec(dllexport)  BOOLEAN __stdcall InitializeChangeNotify(void)
{
	try
	{
		const HANDLE hThread = CreateThread(nullptr, 0, &InitEventLogThreadProc, nullptr, 0, nullptr);
		if (hThread != NULL)
		{
			CloseHandle(hThread);
		}
		else
		{
			const DWORD error = GetLastError();
			OutputDebugString(L"Failed to create event log initialization thread; event log will initialize lazily on first use");
			wchar_t codeBuf[32] = {};
			_snwprintf_s(codeBuf, _countof(codeBuf), _TRUNCATE, L"%lu", static_cast<unsigned long>(error));
			eventlog::getInstance().logw(
				EVENTLOG_ERROR_TYPE,
				MSG_WIN32ERROR,
				2,
				codeBuf,
				L"Failed to start the background event log initialization thread; event log registration will retry on first password evaluation.");
		}

		// Return TRUE even when background handle warm-up cannot spawn so LSA keeps the filter active; getHandle() registers lazily on first evaluation.
		return TRUE;
	}
	catch (...)
	{
		return TRUE;
	}
}

extern "C" __declspec(dllexport) NTSTATUS __stdcall PasswordChangeNotify(
	PUNICODE_STRING UserName,
	ULONG RelativeId,
	PUNICODE_STRING NewPassword
)
{
	return 0L;
}

extern "C" __declspec(dllexport) BOOLEAN __stdcall PasswordFilter(
	PUNICODE_STRING AccountName,
	PUNICODE_STRING FullName,
	PUNICODE_STRING Password,
	BOOLEAN SetOperation
)
{
	try
	{
		bool simulate = false;
		const bool allowOnError = SetOperation
			? (GetRootRegDwordNoThrow(L"AllowPasswordSetOnError", 1) != 0)
			: (GetRootRegDwordNoThrow(L"AllowPasswordChangeOnError", 1) != 0);

		try
		{
			if (GetRootRegDwordNoThrow(REG_VALUE_DISABLED, 0) != 0)
			{
				eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_AGENT_DISABLED, 0);
				return TRUE;
			}

			if (Password == nullptr || Password->Buffer == nullptr || Password->Length < static_cast<USHORT>(sizeof(WCHAR)))
			{
				return FALSE;
			}

			simulate = GetRootRegDwordNoThrow(REG_VALUE_AUDITONLY, 0) != 0;

			const std::wstring accountName = (AccountName != nullptr && AccountName->Buffer != nullptr && AccountName->Length >= sizeof(WCHAR))
				? std::wstring(AccountName->Buffer, AccountName->Length / sizeof(WCHAR))
				: std::wstring();
			const std::wstring fullName = (FullName != nullptr && FullName->Buffer != nullptr && FullName->Length >= sizeof(WCHAR))
				? std::wstring(FullName->Buffer, FullName->Length / sizeof(WCHAR))
				: std::wstring();

			const SecureArrayT<WCHAR> password = UnicodeStringToWcharArray(*Password);

			const int result = ProcessPassword(password, accountName, fullName, SetOperation);

			if (result == FILTER_ERROR)
			{
				OutputDebugString(L"Rejected password because one or more policy checks failed during evaluation");
				eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_ON_ERROR, 1, SetOperation ? L"set" : L"change");
				return simulate ? TRUE : FALSE;
			}

			if (simulate)
			{
				return TRUE;
			}

			return result == PASSWORD_APPROVED ? TRUE : FALSE;
		}
		catch (std::system_error const& e)
		{
			OutputDebugString(L"Win32 error caught");

			wchar_t codeBuf[32] = {};
			wchar_t msgBuf[512] = {};
			_snwprintf_s(codeBuf, _countof(codeBuf), _TRUNCATE, L"%d", e.code().value());
			_snwprintf_s(msgBuf, _countof(msgBuf), _TRUNCATE, L"%hs", e.what() != nullptr ? e.what() : "system_error");
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_WIN32ERROR, 2, codeBuf, msgBuf);

			if (!allowOnError)
			{
				OutputDebugString(L"Rejected password because AllowPasswordSetOnError or AllowPasswordChangeOnError was zero");
				eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_ON_ERROR, 1, SetOperation ? L"set" : L"change");
				return simulate ? TRUE : FALSE;
			}
		}
		catch (std::exception const& e)
		{
			OutputDebugString(L"Other error caught");

			wchar_t msgBuf[512] = {};
			_snwprintf_s(msgBuf, _countof(msgBuf), _TRUNCATE, L"%hs", e.what() != nullptr ? e.what() : "std::exception");
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_UNEXPECTEDERROR, 1, msgBuf);

			if (!allowOnError)
			{
				OutputDebugString(L"Rejected password because AllowPasswordSetOnError or AllowPasswordChangeOnError was zero");
				eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_ON_ERROR, 1, SetOperation ? L"set" : L"change");
				return simulate ? TRUE : FALSE;
			}
		}
		catch (...)
		{
			OutputDebugString(L"Unexpected error caught");

			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_UNEXPECTEDERROR, 1, L"No exception information was available");

			if (!allowOnError)
			{
				OutputDebugString(L"Rejected password because AllowPasswordSetOnError or AllowPasswordChangeOnError was zero");
				eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_ON_ERROR, 1, SetOperation ? L"set" : L"change");
				return simulate ? TRUE : FALSE;
			}
		}

		OutputDebugString(L"Approved password");
		return TRUE;
	}
	catch (...)
	{
		// Non-allocating outermost C ABI boundary guard for LSASS (N14): fail closed without allocating or logging.
		return FALSE;
	}
}

extern "C" __declspec(dllexport) int __stdcall PasswordFilterEx(
	LPCWSTR AccountName,
	LPCWSTR FullName,
	LPCWSTR Password,
	BOOLEAN SetOperation
)
{
	try
	{
		try
		{
			if (GetRootRegDwordNoThrow(REG_VALUE_DISABLED, 0) != 0)
			{
				eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_AGENT_DISABLED, 0);
				return PASSWORD_APPROVED;
			}

			if (Password == nullptr || Password[0] == L'\0')
			{
				return PASSWORD_REJECTED_BLANK;
			}

			const std::wstring accountName = AccountName != nullptr ? AccountName : L"";
			const std::wstring fullName = FullName != nullptr ? FullName : L"";
			const SecureArrayT<WCHAR> password = StringToWcharArray(Password);

			return ProcessPassword(password, accountName, fullName, SetOperation);
		}
		catch (std::system_error const& e)
		{
			OutputDebugString(L"Win32 error caught");
			wchar_t codeBuf[32] = {};
			wchar_t msgBuf[512] = {};
			_snwprintf_s(codeBuf, _countof(codeBuf), _TRUNCATE, L"%d", e.code().value());
			_snwprintf_s(msgBuf, _countof(msgBuf), _TRUNCATE, L"%hs", e.what() != nullptr ? e.what() : "system_error");
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_WIN32ERROR, 2, codeBuf, msgBuf);
		}
		catch (std::exception const& e)
		{
			OutputDebugString(L"Other error caught");
			wchar_t msgBuf[512] = {};
			_snwprintf_s(msgBuf, _countof(msgBuf), _TRUNCATE, L"%hs", e.what() != nullptr ? e.what() : "std::exception");
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_UNEXPECTEDERROR, 1, msgBuf);
		}
		catch (...)
		{
			OutputDebugString(L"Unexpected error caught");
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_UNEXPECTEDERROR, 1, L"No exception information was available");
		}

		return FILTER_ERROR;
	}
	catch (...)
	{
		// Non-allocating outermost C ABI boundary guard (N14): fail closed without allocating or logging.
		return FILTER_ERROR;
	}
}

extern "C" __declspec(dllexport) void __stdcall GetUserPolicySettings(
	LPCWSTR AccountName, user_policy* policy)
{
	if (policy == nullptr)
	{
		return;
	}

	try
	{
		*policy = policy::getpolicy(AccountName != nullptr ? AccountName : L"");
	}
	catch (...)
	{
		*policy = user_policy{};
	}
}
