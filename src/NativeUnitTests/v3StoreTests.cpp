#include "stdafx.h"
#include "CppUnitTest.h"
#include <rpcdce.h>
#include <iomanip>
#include <system_error>
#include <algorithm>
#include <vector>
#include <sddl.h>
#include "FilterTests.h"
#include "../PasswordFilter/passwordevaluator.h"
#include "../PasswordFilter/registry.h"
#include "../PasswordFilter/v3store.h"
#include "../PasswordFilter/hasher.h"
#include "../PasswordFilter/utils.h"

using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace NativeUnitTests
{
	namespace
	{
		// Test fixtures use extended-length paths so they can build folders deeper than MAX_PATH
		std::wstring ExtendedPath(const std::wstring& path)
		{
			return path.rfind(L"\\\\?\\", 0) == 0 ? path : L"\\\\?\\" + path;
		}

		std::wstring SubFolder(const std::wstring& basePath, const std::wstring& subPath)
		{
			return basePath + L"\\" + subPath + L"\\";
		}

		std::wstring CreateUniqueTempRoot(const wchar_t* prefix)
		{
			WCHAR tempDir[MAX_PATH] = {};
			const DWORD len = GetTempPathW(MAX_PATH, tempDir);
			Assert::IsTrue(len > 0 && len < MAX_PATH, L"GetTempPathW failed");

			GUID guid{};
			Assert::AreEqual(S_OK, CoCreateGuid(&guid), L"CoCreateGuid failed");
			WCHAR* uuidStr = nullptr;
			Assert::AreEqual(RPC_S_OK, UuidToStringW(&guid, reinterpret_cast<RPC_WSTR*>(&uuidStr)), L"UuidToStringW failed");
			std::wstring suffix(uuidStr);
			RpcStringFreeW(reinterpret_cast<RPC_WSTR*>(&uuidStr));

			std::wstring root(tempDir);
			if (!root.empty() && root.back() != L'\\')
			{
				root += L'\\';
			}

			root += prefix;
			root += L"-";
			root += suffix;
			return root;
		}

		void CreateDirectoryExtended(const std::wstring& dirPath)
		{
			const std::wstring ext = ExtendedPath(dirPath);
			if (!CreateDirectoryW(ext.c_str(), nullptr))
			{
				const DWORD err = GetLastError();
				Assert::AreEqual(static_cast<DWORD>(ERROR_ALREADY_EXISTS), err, L"CreateDirectoryW failed unexpectedly");
			}
		}

		void RemoveDirectoryTreeExtended(const std::wstring& dirPath) noexcept
		{
			const std::wstring extDir = ExtendedPath(dirPath);
			const DWORD attr = GetFileAttributesW(extDir.c_str());
			if (attr == INVALID_FILE_ATTRIBUTES)
			{
				return;
			}

			if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0)
			{
				SetFileAttributesW(extDir.c_str(), FILE_ATTRIBUTE_NORMAL);
				DeleteFileW(extDir.c_str());
				return;
			}

			std::wstring searchPattern = extDir;
			if (!searchPattern.empty() && searchPattern.back() != L'\\')
			{
				searchPattern += L'\\';
			}
			searchPattern += L'*';

			WIN32_FIND_DATAW findData{};
			HANDLE hFind = FindFirstFileW(searchPattern.c_str(), &findData);
			if (hFind != INVALID_HANDLE_VALUE)
			{
				do
				{
					if (wcscmp(findData.cFileName, L".") == 0 || wcscmp(findData.cFileName, L"..") == 0)
					{
						continue;
					}

					std::wstring child = dirPath;
					if (!child.empty() && child.back() != L'\\')
					{
						child += L'\\';
					}
					child += findData.cFileName;

					if ((findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
					{
						RemoveDirectoryTreeExtended(child);
					}
					else
					{
						const std::wstring extChild = ExtendedPath(child);
						SetFileAttributesW(extChild.c_str(), FILE_ATTRIBUTE_NORMAL);
						DeleteFileW(extChild.c_str());
					}
				} while (FindNextFileW(hFind, &findData));

				FindClose(hFind);
			}

			RemoveDirectoryW(extDir.c_str());
		}

		class ScopedTempDir
		{
		public:
			explicit ScopedTempDir(const std::wstring& dirPath)
				: path(dirPath)
			{
			}

			~ScopedTempDir()
			{
				RemoveDirectoryTreeExtended(path);
			}

		private:
			std::wstring path;
		};

		void InitializeEmptyV3Folders(const std::wstring& basePath)
		{
			CreateDirectoryExtended(basePath);
			CreateDirectoryExtended(SubFolder(basePath, L"v3"));
			CreateDirectoryExtended(SubFolder(basePath, L"v3\\p"));
			CreateDirectoryExtended(SubFolder(basePath, L"v3\\w"));
		}

		std::wstring WriteSinglePasswordRangeEntry(const std::wstring& basePath, const TestString& password)
		{
			const SecureArrayT<BYTE> fullHash = GetNtlmHashBytes(password);
			const std::wstring range = ToHexString(fullHash.get(), fullHash.get() + 2);
			const std::wstring rangeFile = SubFolder(basePath, L"v3\\p") + range + L".db";
			const std::wstring extFile = ExtendedPath(rangeFile);

			HANDLE hFile = CreateFileW(
				extFile.c_str(),
				GENERIC_WRITE,
				0,
				nullptr,
				CREATE_ALWAYS,
				FILE_ATTRIBUTE_NORMAL,
				nullptr);
			Assert::AreNotEqual(INVALID_HANDLE_VALUE, hFile, L"Failed to create test range file");

			DWORD written = 0;
			const BOOL ok = WriteFile(hFile, fullHash.get() + 2, 14, &written, nullptr);
			CloseHandle(hFile);
			Assert::IsTrue(ok != FALSE && written == 14, L"Failed to write test range file bytes");
			return rangeFile;
		}

		int GetStoreConstructorErrorCode(const std::wstring& path)
		{
			try
			{
				v3store store(path);
			}
			catch (const std::system_error& ex)
			{
				return ex.code().value();
			}

			return ERROR_SUCCESS;
		}

		const int kRangeRowSize = 14;

		// The part of the password hash that is stored as a row in its range file
		std::vector<BYTE> GetRangeRow(const TestString& password)
		{
			const SecureArrayT<BYTE> fullHash = GetNtlmHashBytes(password);
			return std::vector<BYTE>(fullHash.get() + 2, fullHash.get() + 2 + kRangeRowSize);
		}

		std::wstring GetPasswordRangeFilePath(const std::wstring& basePath, const TestString& password)
		{
			const SecureArrayT<BYTE> fullHash = GetNtlmHashBytes(password);
			return SubFolder(basePath, L"v3\\p") + ToHexString(fullHash.get(), fullHash.get() + 2) + L".db";
		}

		void WriteRawFile(const std::wstring& filePath, const std::vector<BYTE>& content)
		{
			HANDLE hFile = CreateFileW(ExtendedPath(filePath).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
			Assert::AreNotEqual(INVALID_HANDLE_VALUE, hFile, L"Failed to create test file");

			DWORD written = 0;
			const BOOL ok = content.empty() ? TRUE : WriteFile(hFile, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
			CloseHandle(hFile);
			Assert::IsTrue(ok != FALSE && written == content.size(), L"Failed to write test file bytes");
		}

		void SetFileDacl(const std::wstring& filePath, const wchar_t* sddl)
		{
			PSECURITY_DESCRIPTOR descriptor = nullptr;
			Assert::IsTrue(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr) != FALSE, L"Failed to build the test security descriptor");
			const BOOL ok = SetFileSecurityW(filePath.c_str(), DACL_SECURITY_INFORMATION, descriptor);
			LocalFree(descriptor);
			Assert::IsTrue(ok != FALSE, L"Failed to apply the test security descriptor");
		}

		// Runs a store lookup that must fail and returns the Win32 error code it reported
		template <typename TLookup>
		int GetLookupErrorCode(TLookup lookup)
		{
			try
			{
				lookup();
			}
			catch (const std::system_error& ex)
			{
				return ex.code().value();
			}

			return ERROR_SUCCESS;
		}
	}

	/// <summary>
	/// Add the following words and passwords to complete these unit tests
	/// 
	/// Add-CompromisedPassword "password"
	/// Add-CompromisedPassword "abacus"
	/// Add-BannedWord "abacus"
	/// Add-BannedWord "password"
	/// </summary>

	TEST_CLASS(Storev3Tests)
	{
	public:
		registry reg = registry(L"UnitTests");

		TEST_METHOD(TestBannedPasswordOnSetRaw)
		{
			SetValue(REG_VALUE_CHECKBANNEDPASSWORDONSET, 1);
			TestString password(L"password");
			Assert::IsFalse(ProcessPasswordRaw(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestBannedPasswordOnSetNormalizedAgainstPasswordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONSET, 1);
			TestString password(L"!!$P@s sw_o+rd$#%^$");
			Assert::IsFalse(ProcessPasswordNormalizedPasswordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestBannedPasswordOnSetNormalized2AgainstPasswordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONSET, 1);
			TestString password(L"Password345!");
			Assert::IsFalse(ProcessPasswordNormalizedPasswordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestBannedPasswordOnSetNormalizedAgainstWordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 1);
			TestString password(L"!!$P@s sw_o+rd$#%^$");
			Assert::IsFalse(ProcessPasswordNormalizedWordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestBannedPasswordOnSetNormalized2AgainstWordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 1);
			TestString password(L"Password345!");
			Assert::IsFalse(ProcessPasswordNormalizedWordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestGoodPasswordOnSetRaw)
		{
			SetValue(REG_VALUE_CHECKBANNEDPASSWORDONSET, 1);

			GUID gidReference;
			HRESULT hCreateGuid = CoCreateGuid(&gidReference);
			WCHAR* wszUuid = NULL;
			UuidToStringW(&gidReference, (RPC_WSTR*)&wszUuid);
			TestString password(wszUuid);

			Assert::IsTrue(ProcessPasswordRaw(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestGoodPasswordOnSetNormalizedAgainstPasswordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONSET, 1);
			GUID gidReference;
			HRESULT hCreateGuid = CoCreateGuid(&gidReference);
			WCHAR* wszUuid = NULL;
			UuidToStringW(&gidReference, (RPC_WSTR*)&wszUuid);
			TestString password(wszUuid);

			Assert::IsTrue(ProcessPasswordNormalizedPasswordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestGoodPasswordOnSetNormalizedAgainstWordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 1);
			GUID gidReference;
			HRESULT hCreateGuid = CoCreateGuid(&gidReference);
			WCHAR* wszUuid = NULL;
			UuidToStringW(&gidReference, (RPC_WSTR*)&wszUuid);
			TestString password(wszUuid);

			Assert::IsTrue(ProcessPasswordNormalizedWordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), TRUE, reg));
		}

		TEST_METHOD(TestBannedPasswordOnChangeRaw)
		{
			SetValue(REG_VALUE_CHECKBANNEDPASSWORDONCHANGE, 1);
			TestString password(L"password");
			Assert::IsFalse(ProcessPasswordRaw(password, std::wstring(L"accountName"), std::wstring(L"full name"), FALSE, reg));
		}

		TEST_METHOD(TestBannedPasswordOnChangeNormalizedAgainstPasswordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONCHANGE, 1);
			TestString password(L"!!$P@s sw_o+rd$#%^$");
			Assert::IsFalse(ProcessPasswordNormalizedPasswordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), FALSE, reg));
		}

		TEST_METHOD(TestBannedPasswordOnChangeNormalizedAgainstWordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONCHANGE, 1);
			TestString password(L"!!abacus#%^$");
			Assert::IsFalse(ProcessPasswordNormalizedWordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), FALSE, reg));
		}

		TEST_METHOD(TestGoodPasswordOnChangeRaw)
		{
			SetValue(REG_VALUE_CHECKBANNEDPASSWORDONCHANGE, 1);

			GUID gidReference;
			HRESULT hCreateGuid = CoCreateGuid(&gidReference);
			WCHAR* wszUuid = NULL;
			UuidToStringW(&gidReference, (RPC_WSTR*)&wszUuid);
			TestString password(wszUuid);

			Assert::IsTrue(ProcessPasswordRaw(password, std::wstring(L"accountName"), std::wstring(L"full name"), FALSE, reg));
		}

		TEST_METHOD(TestGoodPasswordOnChangeNormalizedAgainstPasswordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONCHANGE, 1);
			
			GUID gidReference;
			HRESULT hCreateGuid = CoCreateGuid(&gidReference);
			WCHAR* wszUuid = NULL;
			UuidToStringW(&gidReference, (RPC_WSTR*)&wszUuid);
			TestString password(wszUuid);

			Assert::IsTrue(ProcessPasswordNormalizedPasswordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), FALSE, reg));
		}

		TEST_METHOD(TestGoodPasswordOnChangeNormalizedAgainstWordStore)
		{
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONCHANGE, 1);
			GUID gidReference;
			HRESULT hCreateGuid = CoCreateGuid(&gidReference);
			WCHAR* wszUuid = NULL;
			UuidToStringW(&gidReference, (RPC_WSTR*)&wszUuid);
			TestString password(wszUuid);

			Assert::IsTrue(ProcessPasswordNormalizedWordStore(password, std::wstring(L"accountName"), std::wstring(L"full name"), FALSE, reg));
		}

		private:
		TEST_METHOD_INITIALIZE(CleanupRegistry)
		{
			SetValue(REG_VALUE_CHECKBANNEDPASSWORDONCHANGE, 0);
			SetValue(REG_VALUE_CHECKBANNEDPASSWORDONSET, 0);
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONCHANGE, 0);
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDPASSWORDONSET, 0);
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONCHANGE, 0);
			SetValue(REG_VALUE_CHECKNORMALIZEDBANNEDWORDONSET, 0);
		}
	};

	TEST_CLASS(StorePathValidationUnitTests)
	{
	public:
		TEST_METHOD(ConstructorRejectsEmptyAndRelativeStorePaths)
		{
			for (const wchar_t* path : { L"", L"store", L".\\store", L"..\\store", L"/store", L"\\store", L"C:store", L"\\\\server", L"lpp-relative-store-must-not-be-created" })
			{
				Assert::AreEqual(static_cast<int>(ERROR_BAD_PATHNAME), GetStoreConstructorErrorCode(path), path);
			}

			Assert::AreEqual(INVALID_FILE_ATTRIBUTES, GetFileAttributesW(L"lpp-relative-store-must-not-be-created"), L"A relative store path must not be created under the current directory");
		}

		TEST_METHOD(ConstructorCreatesMissingStoreFolderWhenParentExists)
		{
			const std::wstring parent = CreateUniqueTempRoot(L"lpp-missing-base");
			ScopedTempDir guard(parent);
			CreateDirectoryExtended(parent);

			const std::wstring missingBase = parent + L"\\store";
			Assert::AreEqual(static_cast<int>(ERROR_SUCCESS), GetStoreConstructorErrorCode(missingBase));
			Assert::AreEqual(static_cast<DWORD>(FILE_ATTRIBUTE_DIRECTORY), GetFileAttributesW(missingBase.c_str()) & FILE_ATTRIBUTE_DIRECTORY, L"The store folder is created when only the last folder is missing");

			const std::wstring missingParent = parent + L"\\missing\\store";
			Assert::AreEqual(static_cast<int>(ERROR_PATH_NOT_FOUND), GetStoreConstructorErrorCode(missingParent));
			Assert::AreEqual(INVALID_FILE_ATTRIBUTES, GetFileAttributesW((parent + L"\\missing").c_str()));
		}

		TEST_METHOD(StoreWithoutRangeFoldersIsAValidEmptyStore)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-empty-base");
			ScopedTempDir guard(basePath);
			CreateDirectoryExtended(basePath);

			TestString candidate(L"password");

			// Neither range folder exists
			{
				v3store store(basePath);
				Assert::IsFalse(store.IsPasswordInPasswordStore(candidate));
				Assert::IsFalse(store.IsPasswordInWordStore(candidate));
			}

			// Only the compromised password folder exists, and it has data
			CreateDirectoryExtended(SubFolder(basePath, L"v3"));
			CreateDirectoryExtended(SubFolder(basePath, L"v3\\p"));
			WriteSinglePasswordRangeEntry(basePath, candidate);
			{
				v3store store(basePath);
				Assert::IsTrue(store.IsPasswordInPasswordStore(candidate));
				Assert::IsFalse(store.IsPasswordInWordStore(candidate));
			}
		}

		TEST_METHOD(StoreWithEmptyRangeFoldersIsAValidEmptyStore)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-empty-folders");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString candidate(L"password");
			v3store store(basePath);
			Assert::IsFalse(store.IsPasswordInPasswordStore(candidate));
			Assert::IsFalse(store.IsPasswordInWordStore(candidate));
		}

		TEST_METHOD(StorePathFormsAcceptedBeforeRemainUsable)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-path-forms");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString targetPwd(L"password");
			TestString cleanPwd(L"UnlistedPathFormCandidate!2026");
			WriteSinglePasswordRangeEntry(basePath, targetPwd);

			std::wstring forwardSlashes = basePath;
			std::replace(forwardSlashes.begin(), forwardSlashes.end(), L'\\', L'/');

			for (const std::wstring& path : { basePath, basePath + L"\\", forwardSlashes, forwardSlashes + L"/", ExtendedPath(basePath) })
			{
				v3store store(path);
				Assert::IsTrue(store.IsPasswordInPasswordStore(targetPwd), path.c_str());
				Assert::IsFalse(store.IsPasswordInPasswordStore(cleanPwd), path.c_str());
			}
		}

		TEST_METHOD(RangeFilePathLongerThanMaxPathMatchesHashes)
		{
			const std::wstring outerRoot = CreateUniqueTempRoot(L"lpp-longpath");
			ScopedTempDir outerGuard(outerRoot);
			CreateDirectoryExtended(outerRoot);

			// The store folder path fits in MAX_PATH, and the range file paths below it do not
			const size_t baseLength = 250;
			std::wstring longBase = outerRoot;
			while (longBase.length() < baseLength)
			{
				size_t segmentLength = min(baseLength - longBase.length() - 1, static_cast<size_t>(100));
				if (baseLength - longBase.length() - 1 - segmentLength == 1)
				{
					segmentLength--;
				}

				longBase += L"\\" + std::wstring(segmentLength, L'a');
				CreateDirectoryExtended(longBase);
			}

			Assert::AreEqual(baseLength, longBase.length());
			InitializeEmptyV3Folders(longBase);

			TestString targetPwd(L"password");
			TestString cleanPwd(L"UnlistedLongPathCandidate!2026");
			const std::wstring rangeFile = WriteSinglePasswordRangeEntry(longBase, targetPwd);
			Assert::IsTrue(rangeFile.length() >= MAX_PATH, L"Expected the range file path to exceed MAX_PATH");

			std::wstring forwardSlashes = longBase;
			std::replace(forwardSlashes.begin(), forwardSlashes.end(), L'\\', L'/');

			for (const std::wstring& path : { longBase, forwardSlashes })
			{
				v3store longStore(path);
				Assert::IsTrue(longStore.IsPasswordInPasswordStore(targetPwd), path.c_str());
				Assert::IsFalse(longStore.IsPasswordInPasswordStore(cleanPwd), path.c_str());
			}
		}
	};

	TEST_CLASS(StoreLookupErrorUnitTests)
	{
	public:
		TEST_METHOD(MissingRangeFileOrRangeFolderIsALookupMiss)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-missing");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString listedPwd(L"password");
			TestString cleanPwd(L"MissingRangeCandidate!2026");
			WriteSinglePasswordRangeEntry(basePath, listedPwd);

			v3store store(basePath);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd));
			Assert::IsFalse(store.IsPasswordInPasswordStore(cleanPwd));
			Assert::IsFalse(store.IsPasswordInWordStore(cleanPwd));

			// Remove the compromised password folder after the store was opened. The store folder is still there, so this is an empty store.
			const std::wstring passwordDir = SubFolder(basePath, L"v3\\p");
			RemoveDirectoryTreeExtended(passwordDir);
			Assert::AreEqual(INVALID_FILE_ATTRIBUTES, GetFileAttributesW(passwordDir.c_str()), L"Failed to remove the v3\\p fixture folder");
			Assert::IsFalse(store.IsPasswordInPasswordStore(listedPwd));
			Assert::IsFalse(store.IsPasswordInWordStore(cleanPwd));

			// Remove the whole v3 folder
			RemoveDirectoryTreeExtended(SubFolder(basePath, L"v3"));
			Assert::IsFalse(store.IsPasswordInPasswordStore(listedPwd));
			Assert::IsFalse(store.IsPasswordInWordStore(cleanPwd));

			// Lookups find data on the same store object once it is restored
			InitializeEmptyV3Folders(basePath);
			WriteSinglePasswordRangeEntry(basePath, listedPwd);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd));
		}

		TEST_METHOD(MissingStoreFolderThrowsForBothStores)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-nobase");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString candidate(L"password");
			v3store store(basePath);
			Assert::IsFalse(store.IsPasswordInPasswordStore(candidate));

			RemoveDirectoryTreeExtended(basePath);

			Assert::AreEqual(static_cast<int>(ERROR_PATH_NOT_FOUND), GetLookupErrorCode([&] { store.IsPasswordInPasswordStore(candidate); }));
			Assert::AreEqual(static_cast<int>(ERROR_PATH_NOT_FOUND), GetLookupErrorCode([&] { store.IsPasswordInWordStore(candidate); }));
		}

		TEST_METHOD(RangeFileOpenedExclusivelyThrowsSharingViolationAndRecovers)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-locked");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString listedPwd(L"password");
			const std::wstring rangeFile = WriteSinglePasswordRangeEntry(basePath, listedPwd);

			v3store store(basePath);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd));

			HANDLE exclusive = CreateFileW(rangeFile.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
			Assert::AreNotEqual(INVALID_HANDLE_VALUE, exclusive, L"Failed to open the range file fixture exclusively");
			const int errorCode = GetLookupErrorCode([&] { store.IsPasswordInPasswordStore(listedPwd); });
			CloseHandle(exclusive);

			Assert::AreEqual(static_cast<int>(ERROR_SHARING_VIOLATION), errorCode);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd), L"Lookups must work again once the file is released");
		}

		TEST_METHOD(RangeFileOpenForDeleteOrRenameCanStillBeRead)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-delete");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString listedPwd(L"password");
			const std::wstring rangeFile = WriteSinglePasswordRangeEntry(basePath, listedPwd);

			// A handle with delete access is what a file replace or rename holds. A reader must share delete to open the file alongside it.
			HANDLE replacing = CreateFileW(rangeFile.c_str(), GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
			Assert::AreNotEqual(INVALID_HANDLE_VALUE, replacing, L"Failed to open the range file fixture with delete access");

			v3store store(basePath);
			const int errorCode = GetLookupErrorCode([&] { Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd)); });
			CloseHandle(replacing);

			Assert::AreEqual(static_cast<int>(ERROR_SUCCESS), errorCode);
		}

		TEST_METHOD(RangeFileWithoutReadPermissionThrowsAccessDeniedAndRecovers)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-denied");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString listedPwd(L"password");
			const std::wstring rangeFile = WriteSinglePasswordRangeEntry(basePath, listedPwd);

			v3store store(basePath);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd));

			// Deny reading the file data to everyone while leaving the permissions needed to restore and delete the fixture
			SetFileDacl(rangeFile, L"D:P(D;;0x1;;;WD)(A;;FA;;;WD)");
			const int errorCode = GetLookupErrorCode([&] { store.IsPasswordInPasswordStore(listedPwd); });
			SetFileDacl(rangeFile, L"D:P(A;;FA;;;WD)");

			Assert::AreEqual(static_cast<int>(ERROR_ACCESS_DENIED), errorCode);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd), L"Lookups must work again once read access is restored");
		}

		TEST_METHOD(FolderInPlaceOfRangeFileIsALookupMiss)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-dir");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString candidate(L"password");
			CreateDirectoryExtended(GetPasswordRangeFilePath(basePath, candidate));

			v3store store(basePath);
			Assert::IsFalse(store.IsPasswordInPasswordStore(candidate));
		}

		TEST_METHOD(ReadFailureThrowsInsteadOfReportingMissAndRecovers)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-read");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString listedPwd(L"password");
			const std::wstring rangeFile = WriteSinglePasswordRangeEntry(basePath, listedPwd);

			v3store store(basePath);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd));

			// An exclusive byte range lock held on another handle lets the file be opened, and makes reading it fail
			HANDLE locking = CreateFileW(rangeFile.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
			Assert::AreNotEqual(INVALID_HANDLE_VALUE, locking, L"Failed to open the range file fixture");
			OVERLAPPED lockRange{};
			const BOOL locked = LockFileEx(locking, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, kRangeRowSize, 0, &lockRange);
			const int errorCode = locked ? GetLookupErrorCode([&] { store.IsPasswordInPasswordStore(listedPwd); }) : ERROR_SUCCESS;
			CloseHandle(locking);

			Assert::IsTrue(locked != FALSE, L"Failed to lock the range file fixture");
			Assert::AreEqual(static_cast<int>(ERROR_LOCK_VIOLATION), errorCode);
			Assert::IsTrue(store.IsPasswordInPasswordStore(listedPwd), L"Lookups must work again once the lock is released");
		}

		TEST_METHOD(RangeFileSearchFindsTheRowAtEveryPositionAndNoOthers)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-search");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString targetPwd(L"password");
			const std::vector<BYTE> target = GetRangeRow(targetPwd);
			Assert::IsTrue(target[0] > 0x00 && target[0] < 0xFF, L"The fixture rows must sort below and above the target row");
			const std::wstring rangeFile = GetPasswordRangeFilePath(basePath, targetPwd);

			v3store store(basePath);

			for (int rowsBelow = 0; rowsBelow <= 4; ++rowsBelow)
			{
				for (int rowsAbove = 0; rowsAbove <= 4; ++rowsAbove)
				{
					for (const bool includeTarget : { false, true })
					{
						std::vector<BYTE> content;
						for (int i = 0; i < rowsBelow; ++i)
						{
							std::vector<BYTE> row(kRangeRowSize, 0x00);
							row[1] = static_cast<BYTE>(i);
							content.insert(content.end(), row.begin(), row.end());
						}

						if (includeTarget)
						{
							content.insert(content.end(), target.begin(), target.end());
						}

						for (int i = 0; i < rowsAbove; ++i)
						{
							std::vector<BYTE> row(kRangeRowSize, 0xFF);
							row[1] = static_cast<BYTE>(i);
							content.insert(content.end(), row.begin(), row.end());
						}

						WriteRawFile(rangeFile, content);
						Assert::AreEqual(
							includeTarget,
							store.IsPasswordInPasswordStore(targetPwd),
							(std::to_wstring(rowsBelow) + L" rows below, " + std::to_wstring(rowsAbove) + L" rows above").c_str());
					}
				}
			}
		}

		TEST_METHOD(RangeFileWithPartialRowIsReportedAsCorrupted)
		{
			const std::wstring basePath = CreateUniqueTempRoot(L"lpp-lookup-corrupt");
			ScopedTempDir guard(basePath);
			InitializeEmptyV3Folders(basePath);

			TestString targetPwd(L"password");
			std::vector<BYTE> content = GetRangeRow(targetPwd);
			content.push_back(0);
			WriteRawFile(GetPasswordRangeFilePath(basePath, targetPwd), content);

			v3store store(basePath);
			bool caughtCorrupted = false;
			try
			{
				store.IsPasswordInPasswordStore(targetPwd);
			}
			catch (const std::invalid_argument&)
			{
				caughtCorrupted = true;
			}

			Assert::IsTrue(caughtCorrupted, L"Expected a range file with a partial row to be reported as corrupted");
		}
	};
}
