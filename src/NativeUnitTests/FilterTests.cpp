#include "stdafx.h"
#include "CppUnitTest.h"
#include "../PasswordFilter/filter.h"
#include "../PasswordFilter/passwordevaluator.h"
#include "../PasswordFilter/registry.h"
#include "../PasswordFilter/eventlog.h"
#include "../PasswordFilter/messages.h"
#include "../PasswordFilter/hasher.h"
#include "../PasswordFilter/utils.h"
#include <fstream>
#include <map>
#include <new>
#include <regex>
#include <stdexcept>
#include <system_error>
#include <vector>

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace NativeUnitTests
{
	namespace
	{
		unsigned int g_executedMask = 0;

		BOOLEAN CheckStep0Pass(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 0);
			return TRUE;
		}

		BOOLEAN CheckStep1ThrowRegexError(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 1);
			throw std::regex_error(std::regex_constants::error_paren);
		}

		BOOLEAN CheckStep2Pass(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 2);
			return TRUE;
		}

		BOOLEAN CheckStep3RejectBanned(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 3);
			return FALSE;
		}

		BOOLEAN CheckStep4Pass(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 4);
			return TRUE;
		}

		BOOLEAN CheckThrowSystemError(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 5);
			throw std::system_error(ERROR_SHARING_VIOLATION, std::system_category(), "Simulated store sharing violation");
		}

		BOOLEAN CheckThrowInvalidArgument(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 6);
			throw std::invalid_argument("Simulated corrupted store file");
		}

		BOOLEAN CheckThrowBadAlloc(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 7);
			throw std::bad_alloc();
		}

		BOOLEAN CheckThrowNonStdInt(const SecureArrayT<WCHAR>&, const std::wstring&, const std::wstring&, const BOOLEAN&, const registry&)
		{
			g_executedMask |= (1u << 8);
			throw 42;
		}

		class ScopedRegKeyGuard
		{
		public:
			explicit ScopedRegKeyGuard(const std::wstring& subKeyPath, bool removeSubKeyOnDestroy = false, HKEY rootKey = HKEY_LOCAL_MACHINE)
				: hive(rootKey), keyPath(subKeyPath), deleteSubKey(removeSubKeyOnDestroy), keyExistedBefore(false)
			{
				HKEY existing = NULL;
				if (RegOpenKeyExW(hive, keyPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &existing) == ERROR_SUCCESS)
				{
					keyExistedBefore = true;
					RegCloseKey(existing);
				}
			}

			~ScopedRegKeyGuard()
			{
				HKEY hKey = NULL;
				if (RegOpenKeyExW(hive, keyPath.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS)
				{
					for (const auto& entry : savedValues)
					{
						if (entry.second.existed)
						{
							const BYTE* dataPtr = entry.second.data.empty() ? nullptr : entry.second.data.data();
							RegSetValueExW(
								hKey,
								entry.first.c_str(),
								0,
								entry.second.type,
								dataPtr,
								static_cast<DWORD>(entry.second.data.size()));
						}
						else
						{
							RegDeleteValueW(hKey, entry.first.c_str());
						}
					}

					RegCloseKey(hKey);
				}

				if (deleteSubKey && !keyExistedBefore)
				{
					RegDeleteKeyExW(hive, keyPath.c_str(), KEY_WOW64_64KEY, 0);
				}
			}

			void SetDword(const std::wstring& valueName, DWORD value)
			{
				HKEY hKey = OpenWritable();
				SnapshotOriginalIfNeeded(hKey, valueName);
				const LSTATUS status = RegSetValueExW(hKey, valueName.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
				RegCloseKey(hKey);
				if (status != ERROR_SUCCESS)
				{
					throw std::system_error(status, std::system_category(), "RegSetValueExW DWORD failed");
				}
			}

			void SetString(const std::wstring& valueName, const std::wstring& value)
			{
				HKEY hKey = OpenWritable();
				SnapshotOriginalIfNeeded(hKey, valueName);
				const DWORD byteLen = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
				const LSTATUS status = RegSetValueExW(hKey, valueName.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()), byteLen);
				RegCloseKey(hKey);
				if (status != ERROR_SUCCESS)
				{
					throw std::system_error(status, std::system_category(), "RegSetValueExW REG_SZ failed");
				}
			}

			void Delete(const std::wstring& valueName)
			{
				HKEY hKey = OpenWritable();
				SnapshotOriginalIfNeeded(hKey, valueName);
				RegDeleteValueW(hKey, valueName.c_str());
				RegCloseKey(hKey);
			}

		private:
			struct SavedRegValue
			{
				bool existed = false;
				DWORD type = 0;
				std::vector<BYTE> data;
			};

			void SnapshotOriginalIfNeeded(HKEY hKey, const std::wstring& valueName)
			{
				if (savedValues.find(valueName) != savedValues.end())
				{
					return;
				}

				SavedRegValue snapshot;
				DWORD type = 0;
				DWORD size = 0;
				const LSTATUS queryStatus = RegQueryValueExW(hKey, valueName.c_str(), nullptr, &type, nullptr, &size);
				if (queryStatus == ERROR_SUCCESS)
				{
					snapshot.existed = true;
					snapshot.type = type;
					snapshot.data.resize(size);
					if (size > 0)
					{
						const LSTATUS readStatus = RegQueryValueExW(hKey, valueName.c_str(), nullptr, &type, snapshot.data.data(), &size);
						if (readStatus != ERROR_SUCCESS)
						{
							throw std::system_error(readStatus, std::system_category(), "RegQueryValueExW snapshot read failed");
						}

						snapshot.data.resize(size);
					}
				}
				else if (queryStatus != ERROR_FILE_NOT_FOUND)
				{
					throw std::system_error(queryStatus, std::system_category(), "RegQueryValueExW snapshot size failed");
				}

				savedValues.emplace(valueName, std::move(snapshot));
			}

			HKEY OpenWritable() const
			{
				HKEY hKey = NULL;
				const LSTATUS status = RegCreateKeyExW(
					hive,
					keyPath.c_str(),
					0,
					NULL,
					0,
					KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
					NULL,
					&hKey,
					NULL);
				if (status != ERROR_SUCCESS)
				{
					throw std::system_error(status, std::system_category(), "RegCreateKeyExW failed");
				}

				return hKey;
			}

			HKEY hive;
			std::wstring keyPath;
			std::map<std::wstring, SavedRegValue> savedValues;
			bool deleteSubKey;
			bool keyExistedBefore;
		};

		class ScopedTempFileGuard
		{
		public:
			explicit ScopedTempFileGuard(const std::wstring& targetPath)
				: path(targetPath), created(false)
			{
			}

			~ScopedTempFileGuard()
			{
				if (created)
				{
					DeleteFileW(path.c_str());
				}
			}

			void CreateCorruptBytes(size_t byteCount)
			{
				Assert::AreEqual(INVALID_FILE_ATTRIBUTES, GetFileAttributesW(path.c_str()), L"Expected synthetic range file not to exist before test");
				std::ofstream out(path, std::ios::binary | std::ios::trunc);
				Assert::IsTrue(out.is_open(), L"Failed to create synthetic corrupt range file");
				std::vector<char> bytes(byteCount, 0x5A);
				out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
				out.close();
				created = true;
			}

		private:
			std::wstring path;
			bool created;
		};

		std::wstring GetPasswordStoreRangePath(const std::wstring& storeBasePath, const TestString& password)
		{
			const SecureArrayT<BYTE> ntlmHash = GetNtlmHashBytes(password);
			const std::wstring range = ToHexString(ntlmHash.get(), ntlmHash.get() + 2, true, false);
			std::wstring fullPath = storeBasePath;
			if (!fullPath.empty() && fullPath.back() != L'\\')
			{
				fullPath += L'\\';
			}

			fullPath += L"v3\\p\\";
			fullPath += range;
			fullPath += L".db";
			return fullPath;
		}
	}

	TEST_CLASS(PolicyContainmentUnitTests)
	{
	public:
		TEST_METHOD(PerCheckExceptionFailsClosedAfterRunningRemainingChecks)
		{
			g_executedMask = 0;
			const registry reg(L"UnitTests");
			TestString password(L"ValidCandidate!2026");

			const PolicyCheckDefinition checks[] =
			{
				{ L"MinimumLength", PASSWORD_REJECTED_LENGTH, &CheckStep0Pass },
				{ L"RegexApprove", PASSWORD_REJECTED_REGEX_APPROVE, &CheckStep1ThrowRegexError },
				{ L"ValidatePasswordDoesntContainAccountName", PASSWORD_REJECTED_CONTAINS_ACCOUNT_NAME, &CheckStep2Pass },
				{ L"NormalizedBannedPasswordStore", PASSWORD_REJECTED_BANNED_NORMALIZED_PASSWORD, &CheckStep4Pass },
			};

			const int result = EvaluatePasswordPolicyChecks(
				password,
				L"testuser",
				L"Test User",
				TRUE,
				reg,
				checks,
				_countof(checks));

			Assert::AreEqual(FILTER_ERROR, result);
			Assert::AreEqual((1u << 0) | (1u << 1) | (1u << 2) | (1u << 4), g_executedMask);
		}

		TEST_METHOD(PerCheckExceptionDoesNotSuppressSubsequentRejection)
		{
			g_executedMask = 0;
			const registry reg(L"UnitTests");
			TestString password(L"CompromisedCandidate!2026");

			const PolicyCheckDefinition checks[] =
			{
				{ L"MinimumLength", PASSWORD_REJECTED_LENGTH, &CheckStep0Pass },
				{ L"RegexApprove", PASSWORD_REJECTED_REGEX_APPROVE, &CheckStep1ThrowRegexError },
				{ L"ValidatePasswordDoesntContainAccountName", PASSWORD_REJECTED_CONTAINS_ACCOUNT_NAME, &CheckStep2Pass },
				{ L"BannedPasswordStore", PASSWORD_REJECTED_BANNED, &CheckStep3RejectBanned },
				{ L"NormalizedBannedPasswordStore", PASSWORD_REJECTED_BANNED_NORMALIZED_PASSWORD, &CheckStep4Pass },
			};

			const int result = EvaluatePasswordPolicyChecks(
				password,
				L"testuser",
				L"Test User",
				FALSE,
				reg,
				checks,
				_countof(checks));

			Assert::AreEqual(PASSWORD_REJECTED_BANNED, result);
			Assert::AreEqual((1u << 0) | (1u << 1) | (1u << 2) | (1u << 3), g_executedMask);
		}

		TEST_METHOD(SystemErrorStdExceptionBadAllocAndUnknownExceptionsContainAndFailClosed)
		{
			g_executedMask = 0;
			const registry reg(L"UnitTests");
			TestString password(L"MultiExceptionProbe!2026");

			const PolicyCheckDefinition allFailingThenPassing[] =
			{
				{ L"StoreSystemError", PASSWORD_REJECTED_BANNED, &CheckThrowSystemError },
				{ L"StoreCorruptError", PASSWORD_REJECTED_BANNED, &CheckThrowInvalidArgument },
				{ L"AllocationFailure", PASSWORD_REJECTED_COMPLEXITY_POINTS, &CheckThrowBadAlloc },
				{ L"UnknownNonStdException", PASSWORD_REJECTED_REGEX_REJECT, &CheckThrowNonStdInt },
				{ L"FinalCheckStillRuns", PASSWORD_REJECTED_LENGTH, &CheckStep4Pass },
			};

			const int failClosedResult = EvaluatePasswordPolicyChecks(
				password,
				L"testuser",
				L"Test User",
				TRUE,
				reg,
				allFailingThenPassing,
				_countof(allFailingThenPassing));

			Assert::AreEqual(FILTER_ERROR, failClosedResult);
			Assert::AreEqual((1u << 5) | (1u << 6) | (1u << 7) | (1u << 8) | (1u << 4), g_executedMask);

			g_executedMask = 0;
			const PolicyCheckDefinition allFailingThenRejecting[] =
			{
				{ L"StoreSystemError", PASSWORD_REJECTED_BANNED, &CheckThrowSystemError },
				{ L"AllocationFailure", PASSWORD_REJECTED_COMPLEXITY_POINTS, &CheckThrowBadAlloc },
				{ L"UnknownNonStdException", PASSWORD_REJECTED_REGEX_REJECT, &CheckThrowNonStdInt },
				{ L"BannedPasswordStore", PASSWORD_REJECTED_BANNED, &CheckStep3RejectBanned },
			};

			const int rejectedResult = EvaluatePasswordPolicyChecks(
				password,
				L"testuser",
				L"Test User",
				TRUE,
				reg,
				allFailingThenRejecting,
				_countof(allFailingThenRejecting));

			Assert::AreEqual(PASSWORD_REJECTED_BANNED, rejectedResult);
			Assert::AreEqual((1u << 5) | (1u << 7) | (1u << 8) | (1u << 3), g_executedMask);
		}

		TEST_METHOD(NullEvaluatorAndNullTableFailClosedSafely)
		{
			g_executedMask = 0;
			const registry reg(L"UnitTests");
			TestString password(L"NullHandlerProbe!2026");

			const PolicyCheckDefinition withNullHandler[] =
			{
				{ L"NullHandlerCheck", PASSWORD_REJECTED_REGEX_APPROVE, nullptr },
				{ L"TrailingPassCheck", PASSWORD_REJECTED_LENGTH, &CheckStep0Pass },
			};

			Assert::AreEqual(
				FILTER_ERROR,
				EvaluatePasswordPolicyChecks(password, L"testuser", L"Test User", TRUE, reg, withNullHandler, _countof(withNullHandler)));
			Assert::AreEqual(1u << 0, g_executedMask);

			Assert::AreEqual(
				FILTER_ERROR,
				EvaluatePasswordPolicyChecks(password, L"testuser", L"Test User", TRUE, reg, nullptr, 1));
		}

		TEST_METHOD(EventLogStackBufferClampsInsertStringCountsWithoutThrowing)
		{
			eventlog::getInstance().logw(EVENTLOG_INFORMATION_TYPE, MSG_AGENT_INITIALIZED, -1);
			eventlog::getInstance().logw(EVENTLOG_INFORMATION_TYPE, MSG_AGENT_INITIALIZED, 0);
			eventlog::getInstance().logw(
				EVENTLOG_INFORMATION_TYPE,
				MSG_UNEXPECTEDERROR,
				20,
				L"s0", L"s1", L"s2", L"s3", L"s4", L"s5", L"s6", L"s7",
				L"s8", L"s9", L"s10", L"s11", L"s12", L"s13", L"s14", L"s15",
				L"s16", L"s17", L"s18", L"s19");

			eventlog::getInstance().log(EVENTLOG_INFORMATION_TYPE, MSG_AGENT_INITIALIZED, -1);
			eventlog::getInstance().log(EVENTLOG_INFORMATION_TYPE, MSG_AGENT_INITIALIZED, 0);
			eventlog::getInstance().log(
				EVENTLOG_INFORMATION_TYPE,
				MSG_UNEXPECTEDERROR,
				20,
				"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
				"s8", "s9", "s10", "s11", "s12", "s13", "s14", "s15",
				"s16", "s17", "s18", "s19");
		}

		TEST_METHOD(AbiExportsRejectNullAndBlankInputsCleanly)
		{
			UNICODE_STRING user = {};
			RtlInitUnicodeString(&user, L"testuser");
			UNICODE_STRING full = {};
			RtlInitUnicodeString(&full, L"Test User");
			UNICODE_STRING emptyPwd = {};

			Assert::AreEqual(static_cast<BOOLEAN>(FALSE), PasswordFilter(&user, &full, nullptr, TRUE));
			Assert::AreEqual(static_cast<BOOLEAN>(FALSE), PasswordFilter(&user, &full, &emptyPwd, TRUE));
			Assert::AreEqual(static_cast<BOOLEAN>(FALSE), PasswordFilter(nullptr, nullptr, &emptyPwd, FALSE));

			Assert::AreEqual(PASSWORD_REJECTED_BLANK, PasswordFilterEx(L"testuser", L"Test User", nullptr, TRUE));
			Assert::AreEqual(PASSWORD_REJECTED_BLANK, PasswordFilterEx(L"testuser", L"Test User", L"", FALSE));
			Assert::AreEqual(PASSWORD_REJECTED_BLANK, PasswordFilterEx(nullptr, nullptr, L"", TRUE));

			GetUserPolicySettings(nullptr, nullptr);
			user_policy pol = {};
			GetUserPolicySettings(nullptr, &pol);
		}

		TEST_METHOD(EventLogInitIsNoExceptAndScopedRegGuardRestoresPriorValues)
		{
			static_assert(noexcept(eventlog::init()), "eventlog::init must remain noexcept for LSASS worker thread safety");
			eventlog::init();

			// Verify ScopedRegKeyGuard restores pre-existing values and removes newly created values under HKCU (runs without elevation).
			const std::wstring testSubKey = L"Software\\Lithnet\\PasswordFilter\\NativeUnitTestGuardProbe";
			{
				ScopedRegKeyGuard outerSetup(testSubKey, true, HKEY_CURRENT_USER);
				outerSetup.SetDword(L"ExistingDword", 7);
				outerSetup.SetString(L"ExistingString", L"OriginalPattern");

				{
					ScopedRegKeyGuard innerMutation(testSubKey, true, HKEY_CURRENT_USER);
					innerMutation.SetDword(L"ExistingDword", 99);
					innerMutation.SetString(L"ExistingString", L"^(broken");
					innerMutation.SetDword(L"TemporaryDword", 1);
				}

				DWORD restoredDword = 0;
				DWORD dwordSize = sizeof(restoredDword);
				Assert::AreEqual(
					static_cast<LSTATUS>(ERROR_SUCCESS),
					RegGetValueW(HKEY_CURRENT_USER, testSubKey.c_str(), L"ExistingDword", RRF_RT_DWORD, nullptr, &restoredDword, &dwordSize));
				Assert::AreEqual(static_cast<DWORD>(7), restoredDword);

				wchar_t restoredStr[64] = {};
				DWORD strSize = sizeof(restoredStr);
				Assert::AreEqual(
					static_cast<LSTATUS>(ERROR_SUCCESS),
					RegGetValueW(HKEY_CURRENT_USER, testSubKey.c_str(), L"ExistingString", RRF_RT_REG_SZ, nullptr, restoredStr, &strSize));
				Assert::AreEqual(L"OriginalPattern", restoredStr);

				DWORD tempVal = 0;
				DWORD tempSize = sizeof(tempVal);
				Assert::AreEqual(
					static_cast<LSTATUS>(ERROR_FILE_NOT_FOUND),
					RegGetValueW(HKEY_CURRENT_USER, testSubKey.c_str(), L"TemporaryDword", RRF_RT_DWORD, nullptr, &tempVal, &tempSize));
			}
		}
	};

	TEST_CLASS(FilterTests)
	{
	public:
		TEST_METHOD(InvalidRegexApproveDoesNotSuppressCompromisedStoreRejection)
		{
			ScopedRegKeyGuard isolatedGuard(std::wstring(REG_BASE_POLICY_KEY) + L"\\FilterTests", true);
			isolatedGuard.SetString(REG_VALUE_REGEXAPPROVE, L"^(abc");
			isolatedGuard.SetDword(REG_VALUE_CHECKBANNEDPASSWORDONSET, 1);

			const registry reg(L"FilterTests");
			TestString compromisedPassword(L"password");

			const int result = ProcessPassword(compromisedPassword, L"accountName", L"full name", TRUE, reg);
			Assert::AreEqual(PASSWORD_REJECTED_BANNED, result);
		}

		TEST_METHOD(InvalidDotNetLookbehindRegexRejectDoesNotSuppressBannedWordRejection)
		{
			ScopedRegKeyGuard isolatedGuard(std::wstring(REG_BASE_POLICY_KEY) + L"\\FilterTests", true);
			isolatedGuard.SetString(REG_VALUE_REGEXREJECT, L"(?<=a)b");
			isolatedGuard.SetDword(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONCHANGE, 1);

			const registry reg(L"FilterTests");
			TestString bannedWordPassword(L"!!abacus#%^$");

			const int result = ProcessPassword(bannedWordPassword, L"accountName", L"full name", FALSE, reg);
			Assert::AreEqual(PASSWORD_REJECTED_BANNED_NORMALIZED_WORD, result);
		}

		TEST_METHOD(InvalidRegexFailsClosedWhenAllUnaffectedChecksPass)
		{
			ScopedRegKeyGuard isolatedGuard(std::wstring(REG_BASE_POLICY_KEY) + L"\\FilterTests", true);
			isolatedGuard.SetDword(REG_VALUE_MINIMUMLENGTH, 8);
			isolatedGuard.SetString(REG_VALUE_REGEXAPPROVE, L"^(abc");
			isolatedGuard.SetDword(REG_VALUE_CHECKBANNEDPASSWORDONSET, 1);
			isolatedGuard.SetDword(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 1);

			const registry reg(L"FilterTests");
			TestString cleanPassword(L"UniqueCleanCandidate!2026#99");

			const int result = ProcessPassword(cleanPassword, L"accountName", L"full name", TRUE, reg);
			Assert::AreEqual(FILTER_ERROR, result);
		}

		TEST_METHOD(BacktrackingRegexComplexityErrorFailsClosedAndPreservesSubsequentStoreChecks)
		{
			ScopedRegKeyGuard isolatedGuard(std::wstring(REG_BASE_POLICY_KEY) + L"\\FilterTests", true);
			isolatedGuard.SetString(REG_VALUE_REGEXAPPROVE, L"^([a-z0-9]+)+$");
			isolatedGuard.SetDword(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 1);

			const registry reg(L"FilterTests");

			// 25 alphanumeric chars followed by '#' exceeds MSVC std::wregex complexity limit, then normalizes to banned word "abacus".
			TestString backtrackingBannedWord(L"abacus1234567890123456789#");
			Assert::AreEqual(
				PASSWORD_REJECTED_BANNED_NORMALIZED_WORD,
				ProcessPassword(backtrackingBannedWord, L"accountName", L"full name", TRUE, reg));

			// Same backtracking complexity error on a non-banned password must fail closed (FILTER_ERROR), not approve.
			TestString backtrackingCleanWord(L"zzzzzz1234567890123456789#");
			Assert::AreEqual(
				FILTER_ERROR,
				ProcessPassword(backtrackingCleanWord, L"accountName", L"full name", TRUE, reg));
		}

		TEST_METHOD(CorruptedPasswordStoreRangeFailsClosedWhileBannedWordStoreStillRejects)
		{
			const registry rootReg;
			const std::wstring storeBasePath = rootReg.GetRegValue(REG_VALUE_STOREPATH, L"");
			Assert::IsFalse(storeBasePath.empty(), L"Expected HKLM Store path to be configured for native store unit tests");

			TestString corruptRawButBannedWord(L"abacus998877#");
			TestString corruptRawAndCleanWord(L"CleanUniqueProbe998877#");

			ScopedTempFileGuard corruptFile1(GetPasswordStoreRangePath(storeBasePath, corruptRawButBannedWord));
			ScopedTempFileGuard corruptFile2(GetPasswordStoreRangePath(storeBasePath, corruptRawAndCleanWord));
			corruptFile1.CreateCorruptBytes(13);
			corruptFile2.CreateCorruptBytes(13);

			ScopedRegKeyGuard isolatedGuard(std::wstring(REG_BASE_POLICY_KEY) + L"\\FilterTests", true);
			isolatedGuard.SetDword(REG_VALUE_CHECKBANNEDPASSWORDONSET, 1);
			isolatedGuard.SetDword(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 1);

			const registry reg(L"FilterTests");

			// Check 8 (BannedPasswordStore) hits 13-byte corrupted range file and fails closed, while Check 9 (NormalizedBannedWordStore) still rejects "abacus".
			Assert::AreEqual(
				PASSWORD_REJECTED_BANNED_NORMALIZED_WORD,
				ProcessPassword(corruptRawButBannedWord, L"accountName", L"full name", TRUE, reg));

			// Check 8 hits 13-byte corrupted range file and Check 9 passes -> overall evaluation fails closed with FILTER_ERROR.
			Assert::AreEqual(
				FILTER_ERROR,
				ProcessPassword(corruptRawAndCleanWord, L"accountName", L"full name", TRUE, reg));
		}

		TEST_METHOD(PasswordFilterAndPasswordFilterExFailClosedEvenWithAllowOnErrorEnabled)
		{
			ScopedRegKeyGuard rootPolicyGuard(REG_BASE_POLICY_KEY);
			ScopedRegKeyGuard defaultPolicyGuard(std::wstring(REG_BASE_POLICY_KEY) + L"\\default");

			rootPolicyGuard.SetDword(REG_VALUE_DISABLED, 0);
			rootPolicyGuard.SetDword(REG_VALUE_AUDITONLY, 0);
			rootPolicyGuard.SetDword(L"AllowPasswordSetOnError", 1);
			rootPolicyGuard.SetDword(L"AllowPasswordChangeOnError", 1);

			defaultPolicyGuard.SetString(REG_VALUE_REGEXAPPROVE, L"^(abc");
			defaultPolicyGuard.SetDword(REG_VALUE_CHECKBANNEDPASSWORDONSET, 1);
			defaultPolicyGuard.SetDword(REG_VALUE_CHECKBANNEDPASSWORDONCHANGE, 1);

			UNICODE_STRING user = {};
			RtlInitUnicodeString(&user, L"testuser");
			UNICODE_STRING full = {};
			RtlInitUnicodeString(&full, L"Test User");

			wchar_t cleanBuf[] = L"UniqueCleanCandidate!2026#99";
			UNICODE_STRING cleanPwd = {};
			RtlInitUnicodeString(&cleanPwd, cleanBuf);

			wchar_t compromisedBuf[] = L"password";
			UNICODE_STRING compromisedPwd = {};
			RtlInitUnicodeString(&compromisedPwd, compromisedBuf);

			// Must fail closed on both Set and Change even when AllowPasswordSetOnError=1 and AllowPasswordChangeOnError=1.
			Assert::AreEqual(static_cast<BOOLEAN>(FALSE), PasswordFilter(&user, &full, &cleanPwd, TRUE));
			Assert::AreEqual(static_cast<BOOLEAN>(FALSE), PasswordFilter(&user, &full, &cleanPwd, FALSE));
			Assert::AreEqual(static_cast<BOOLEAN>(FALSE), PasswordFilter(&user, &full, &compromisedPwd, TRUE));

			Assert::AreEqual(FILTER_ERROR, PasswordFilterEx(L"testuser", L"Test User", L"UniqueCleanCandidate!2026#99", TRUE));
			Assert::AreEqual(PASSWORD_REJECTED_BANNED, PasswordFilterEx(L"testuser", L"Test User", L"password", TRUE));

			// AuditOnly=1 continues to observe without blocking in PasswordFilter.
			rootPolicyGuard.SetDword(REG_VALUE_AUDITONLY, 1);
			Assert::AreEqual(static_cast<BOOLEAN>(TRUE), PasswordFilter(&user, &full, &cleanPwd, TRUE));
		}
	};
}