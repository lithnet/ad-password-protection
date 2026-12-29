#include "stdafx.h"
#include "registry.h"
#include "messages.h"
#include "eventlog.h"
#include "stringnormalization.h"
#include "passwordevaluator.h"
#include <regex>
#include <system_error>
#include <Shlwapi.h>
#include "utils.h"
#include "complexityevaluator.h"
#include "v3store.h"

namespace
{
	enum class PolicyCheckOutcome
	{
		Passed,
		Rejected,
		FailedClosedOnError
	};

	static constexpr PolicyCheckDefinition kDefaultPolicyChecks[] =
	{
		{ L"MinimumLength", PASSWORD_REJECTED_LENGTH, &ProcessPasswordLength },
		{ L"ComplexityThreshold", PASSWORD_REJECTED_COMPLEXITY_THRESHOLD, &ProcessPasswordComplexityThreshold },
		{ L"ComplexityPoints", PASSWORD_REJECTED_COMPLEXITY_POINTS, &ProcessPasswordComplexityPoints },
		{ L"RegexApprove", PASSWORD_REJECTED_REGEX_APPROVE, &ProcessPasswordRegexApprove },
		{ L"RegexReject", PASSWORD_REJECTED_REGEX_REJECT, &ProcessPasswordRegexReject },
		{ L"ValidatePasswordDoesntContainAccountName", PASSWORD_REJECTED_CONTAINS_ACCOUNT_NAME, &ProcessPasswordDoesntContainAccountName },
		{ L"ValidatePasswordDoesntContainFullName", PASSWORD_REJECTED_CONTAINS_FULL_NAME, &ProcessPasswordDoesntContainFullName },
		{ L"BannedPasswordStore", PASSWORD_REJECTED_BANNED, &ProcessPasswordRaw },
		{ L"NormalizedBannedWordStore", PASSWORD_REJECTED_BANNED_NORMALIZED_WORD, &ProcessPasswordNormalizedWordStore },
		{ L"NormalizedBannedPasswordStore", PASSWORD_REJECTED_BANNED_NORMALIZED_PASSWORD, &ProcessPasswordNormalizedPasswordStore },
	};

	// Per-check failure handlers and eventlog::logw/getHandle are noexcept; keep these catch paths strictly stack-only and allocation-free
	// so an allocation failure under memory pressure cannot trigger std::terminate() inside LSASS.
	void LogCheckUnexpectedFailure(LPCWSTR checkName, LPCWSTR operationName, LPCWSTR accountName, const char* reason) noexcept
	{
		wchar_t detail[512] = {};
		_snwprintf_s(
			detail,
			_countof(detail),
			_TRUNCATE,
			L"Policy check '%ls' failed during password %ls evaluation for '%ls' and failed closed: %hs",
			checkName,
			operationName,
			accountName != nullptr ? accountName : L"",
			reason != nullptr ? reason : "Unknown exception");
		OutputDebugStringW(detail);
		eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_UNEXPECTEDERROR, 1, detail);
	}

	PolicyCheckOutcome RunSinglePolicyCheck(
		const PolicyCheckDefinition& check,
		LPCWSTR checkName,
		LPCWSTR operationName,
		const SecureArrayT<WCHAR>& password,
		const std::wstring& accountName,
		const std::wstring& fullName,
		const BOOLEAN& setOperation,
		const registry& reg) noexcept
	{
		try
		{
			const BOOLEAN passed = check.evaluate(password, accountName, fullName, setOperation, reg);
			return passed ? PolicyCheckOutcome::Passed : PolicyCheckOutcome::Rejected;
		}
		catch (std::regex_error const& e)
		{
			wchar_t detail[512] = {};
			_snwprintf_s(
				detail,
				_countof(detail),
				_TRUNCATE,
				L"Policy check '%ls' failed during password %ls evaluation for '%ls' and failed closed (regex_error code %d: %hs). Verify that the configured ECMAScript regular expression is valid.",
				checkName,
				operationName,
				accountName.c_str(),
				static_cast<int>(e.code()),
				e.what() != nullptr ? e.what() : "regex_error");
			OutputDebugStringW(detail);
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_UNEXPECTEDERROR, 1, detail);
			return PolicyCheckOutcome::FailedClosedOnError;
		}
		catch (std::system_error const& e)
		{
			wchar_t codeBuf[32] = {};
			wchar_t detail[512] = {};
			_snwprintf_s(codeBuf, _countof(codeBuf), _TRUNCATE, L"%d", e.code().value());
			_snwprintf_s(
				detail,
				_countof(detail),
				_TRUNCATE,
				L"Policy check '%ls' failed during password %ls evaluation for '%ls' and failed closed: %hs",
				checkName,
				operationName,
				accountName.c_str(),
				e.what() != nullptr ? e.what() : "system_error");
			OutputDebugStringW(detail);
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_WIN32ERROR, 2, codeBuf, detail);
			return PolicyCheckOutcome::FailedClosedOnError;
		}
		catch (std::exception const& e)
		{
			LogCheckUnexpectedFailure(checkName, operationName, accountName.c_str(), e.what());
			return PolicyCheckOutcome::FailedClosedOnError;
		}
		catch (...)
		{
			LogCheckUnexpectedFailure(checkName, operationName, accountName.c_str(), "No exception information was available.");
			return PolicyCheckOutcome::FailedClosedOnError;
		}
	}
}

int EvaluatePasswordPolicyChecks(
	const SecureArrayT<WCHAR> &password,
	const std::wstring &accountName,
	const std::wstring &fullName,
	const BOOLEAN &setOperation,
	const registry &reg,
	const PolicyCheckDefinition* checks,
	size_t checkCount)
{
	const LPCWSTR operationName = setOperation ? L"set" : L"change";

	eventlog::getInstance().logw(EVENTLOG_INFORMATION_TYPE, MSG_PROCESSING_REQUEST, 3, operationName, accountName.c_str(), fullName.c_str());

	if (checks == nullptr && checkCount > 0)
	{
		LogCheckUnexpectedFailure(L"PolicyCheckTable", operationName, accountName.c_str(), "Policy check table was null.");
		return FILTER_ERROR;
	}

	bool hadCheckFailure = false;

	for (size_t i = 0; i < checkCount; ++i)
	{
		const PolicyCheckDefinition& check = checks[i];
		const LPCWSTR checkName = (check.checkName != nullptr) ? check.checkName : L"UnknownCheck";

		if (check.evaluate == nullptr)
		{
			LogCheckUnexpectedFailure(checkName, operationName, accountName.c_str(), "Policy check handler was null.");
			hadCheckFailure = true;
			continue;
		}

		const PolicyCheckOutcome outcome = RunSinglePolicyCheck(
			check,
			checkName,
			operationName,
			password,
			accountName,
			fullName,
			setOperation,
			reg);

		if (outcome == PolicyCheckOutcome::Rejected)
		{
			return check.rejectionCode;
		}

		if (outcome == PolicyCheckOutcome::FailedClosedOnError)
		{
			hadCheckFailure = true;
		}
	}

	if (hadCheckFailure)
	{
		OutputDebugString(L"Password was rejected because one or more policy checks failed during evaluation");
		return FILTER_ERROR;
	}

	OutputDebugString(L"Password was approved by all modules");

	eventlog::getInstance().logw(EVENTLOG_SUCCESS, MSG_PASSWORD_APPROVED, 3, operationName, accountName.c_str(), fullName.c_str());

	return PASSWORD_APPROVED;
}

int ProcessPassword(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	return EvaluatePasswordPolicyChecks(
		password,
		accountName,
		fullName,
		setOperation,
		reg,
		kDefaultPolicyChecks,
		_countof(kDefaultPolicyChecks));
}

int ProcessPassword(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation)
{
	try
	{
		const registry reg = registry::GetRegistryForUser(accountName);
		return ProcessPassword(password, accountName, fullName, setOperation, reg);
	}
	catch (std::exception const& e)
	{
		LogCheckUnexpectedFailure(L"RegistryPolicyContext", setOperation ? L"set" : L"change", accountName.c_str(), e.what());
		return FILTER_ERROR;
	}
	catch (...)
	{
		LogCheckUnexpectedFailure(L"RegistryPolicyContext", setOperation ? L"set" : L"change", accountName.c_str(), "No exception information was available.");
		return FILTER_ERROR;
	}
}

BOOLEAN ProcessPasswordRaw(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	if ((setOperation && reg.GetRegValue(REG_VALUE_CHECKBANNEDPASSWORDONSET, 0) != 0) || 
		(!setOperation && reg.GetRegValue(REG_VALUE_CHECKBANNEDPASSWORDONCHANGE, 0) != 0))
	{
		OutputDebugString(L"Checking raw password");

		if (v3store::getInstance().IsPasswordInPasswordStore(password))
		{
			OutputDebugString(L"Rejected password as it was found in the banned store");
			eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_BANNED, 3, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str());
			return FALSE;
		}

		OutputDebugString(L"Raw password did not match any existing hashes");
	}

	return TRUE;
}

BOOLEAN ProcessPasswordNormalizedPasswordStore(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	if (setOperation && reg.GetRegValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONSET, 0) != 0 ||
		!setOperation && reg.GetRegValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONCHANGE, 0) != 0 )
	{
		bool result = TRUE;

		const SecureArrayT<WCHAR> normalizedPassword = NormalizePassword(password);
		OutputDebugString(L"Checking normalized password");

		result = v3store::getInstance().IsPasswordInPasswordStore(normalizedPassword);
		if (result)
		{
			OutputDebugString(L"Rejected normalized password as it was found in the banned password store");
			eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_BANNED_NORMALIZED_PASSWORD, 3, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str());
		}
		else
		{
			OutputDebugString(L"Normalized password did not match any existing hashes in the password store");
		}

		return !result;
	}

	return TRUE;
}


BOOLEAN ProcessPasswordNormalizedWordStore(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	if (setOperation && reg.GetRegValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 0) != 0 ||
		!setOperation && reg.GetRegValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONCHANGE, 0) != 0)
	{
		bool result = TRUE;

		const SecureArrayT<WCHAR> normalizedPassword = NormalizePassword(password);
		OutputDebugString(L"Checking normalized password");

		result = v3store::getInstance().IsPasswordInWordStore(normalizedPassword);
		if (result)
		{
			OutputDebugString(L"Rejected normalized password as it was found in the banned word store");
			eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_BANNED_NORMALIZED_WORD, 3, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str());
		}
		else
		{
			OutputDebugString(L"Normalized password did not match any existing hashes in the word store");
		}

		return !result;
	}

	return TRUE;
}


BOOLEAN ProcessPasswordLength(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	const int minLength = reg.GetRegValue(REG_VALUE_MINIMUMLENGTH, 0);

	if (minLength > 0)
	{
		OutputDebugString(L"Checking minimum length");

		if (wcslen(password) < minLength)
		{
			OutputDebugString(L"Rejected password as it did not meet the minimum length requirements");
			eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_MINLENGTH, 5, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str(), std::to_wstring(wcslen(password)).c_str(), std::to_wstring(minLength).c_str());
			return FALSE;
		}

		OutputDebugString(L"Password met the minimum length requirements");
	}

	return TRUE;
}

BOOLEAN ProcessPasswordDoesntContainAccountName(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	int flag = reg.GetRegValue(REG_VALUE_PASSWORDDOESNTCONTAINACCOUNTNAME, 0);

	if (flag != 0 && accountName.length() > 3)
	{
		OutputDebugString(L"Checking to see if password contains account name");

		for each (std::wstring substring in SplitString(accountName, L' '))
		{
			if (substring.length() > 3)
			{
				if (StrStrI(password, substring.c_str()) != NULL)
				{
					OutputDebugString(L"Rejected password as it contained part of the account name");
					eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_CONTAINS_ACCOUNTNAME, 3, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str());
					return FALSE;
				}
			}
		}

		OutputDebugString(L"Password did not contain part of the account name");
	}

	return TRUE;
}

BOOLEAN ProcessPasswordDoesntContainFullName(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	int flag = reg.GetRegValue(REG_VALUE_PASSWORDDOESNTCONTAINFULLNAME, 0);

	if (flag != 0 && fullName.length() > 3)
	{
		OutputDebugString(L"Checking to see if password contains full name");

		for each (std::wstring substring in SplitString(fullName, L' '))
		{
			if (substring.length() > 3)
			{
				if (StrStrI(password, substring.c_str()) != NULL)
				{
					OutputDebugString(L"Rejected password as it contained part of the full name");
					eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_CONTAINS_DISPLAYNAME, 3, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str());
					return FALSE;
				}
			}
		}

		OutputDebugString(L"Password did not contain any part of the full name");
	}

	return TRUE;
}

BOOLEAN ProcessPasswordRegexApprove(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	std::wstring regex = reg.GetRegValue(REG_VALUE_REGEXAPPROVE, L"");

	if (regex.length() > 0)
	{
		OutputDebugString(L"Checking for regular expression approval match");

		std::wregex e(regex, std::regex_constants::icase);

		if (!std::regex_search(password.get(), e))
		{
			OutputDebugString(L"Password did not match the approval regular expression");
			eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_APPROVAL_REGEX, 3, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str());
			return FALSE;
		}

		OutputDebugString(L"Password met the approval regular expression");
	}

	return TRUE;
}

BOOLEAN ProcessPasswordRegexReject(const SecureArrayT<WCHAR> &password, const std::wstring &accountName, const std::wstring &fullName, const BOOLEAN &setOperation, const registry &reg)
{
	std::wstring regex = reg.GetRegValue(REG_VALUE_REGEXREJECT, L"");

	if (regex.length() > 0)
	{
		OutputDebugString(L"Checking for regular expression rejection match");

		std::wregex e(regex, std::regex_constants::icase);

		if (std::regex_search(password.get(), e))
		{
			OutputDebugString(L"Password matched the rejection regular expression");
			eventlog::getInstance().logw(EVENTLOG_WARNING_TYPE, MSG_PASSWORD_REJECTED_REJECTION_REGEX, 3, setOperation ? L"set" : L"change", accountName.c_str(), fullName.c_str());
			return FALSE;
		}

		OutputDebugString(L"Password not did match the rejection regular expression");
	}

	return TRUE;
}
