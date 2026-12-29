#include "stdafx.h"
#include "binarystore.h"
#include <fstream>
#include <algorithm>
#include <memory>
#include "Shlwapi.h"
#include <Pathcch.h>
#include <sstream>
#include <iomanip>
#include "utils.h"
#include "SecureArrayT.h"
#include "eventlog.h"
#include "messages.h"

#pragma comment(lib, "pathcch.lib")

namespace
{
	// PathAllocCombine returns an extended-length path when the result is longer than MAX_PATH
	std::wstring CombinePath(const std::wstring& path, const std::wstring& more)
	{
		PWSTR combined = nullptr;
		const HRESULT hr = PathAllocCombine(path.c_str(), more.c_str(), PATHCCH_ALLOW_LONG_PATHS, &combined);

		if (FAILED(hr))
		{
			throw std::system_error(hr, std::system_category(), "Failed to build the store path");
		}

		const std::unique_ptr<WCHAR, decltype(&LocalFree)> guard(combined, &LocalFree);
		return std::wstring(combined);
	}
}

binarystore::binarystore(const std::wstring& storeBasePath, const std::wstring& storeSubPathPasswordStore, const std::wstring& storeSubPathWordStore, int hashSize, int hashOffset)
{
	this->hashSize = hashSize;
	this->storeSubPathPasswordStore = storeSubPathPasswordStore;
	this->storeSubPathWordStore = storeSubPathWordStore;
	this->storeBasePath = storeBasePath;
	this->hashOffset = hashOffset;

	// The store path must start with a drive or share root, so that the store folder is never resolved or created relative to the process directory
	std::wstring rootedPath = storeBasePath;
	std::replace(rootedPath.begin(), rootedPath.end(), L'/', L'\\');
	PCWSTR rootEnd = nullptr;

	if (FAILED(PathCchSkipRoot(rootedPath.c_str(), &rootEnd)) || rootEnd - rootedPath.c_str() <= 1 || *(rootEnd - 1) != L'\\')
	{
		eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_STOREERROR, 2, std::to_wstring(ERROR_BAD_PATHNAME).c_str(), storeBasePath.c_str());
		throw std::system_error(ERROR_BAD_PATHNAME, std::system_category(), "The store path is not set or is not a fully qualified path");
	}

	if (!DirectoryExists(storeBasePath))
	{
		if (!CreateDirectory(storeBasePath.c_str(), NULL))
		{
			const DWORD error = GetLastError();
			eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_STOREERROR, 2, std::to_wstring(error).c_str(), storeBasePath.c_str());
			throw std::system_error(error, std::system_category(), "Failed to create the store folder");
		}
	}

	// Extended-length paths do not accept forward slashes, so the range paths are built from the path with backslashes
	this->storePathPasswordStore = CombinePath(rootedPath, storeSubPathPasswordStore);
	this->storePathWordStore = CombinePath(rootedPath, storeSubPathWordStore);
}

binarystore::~binarystore()
= default;

bool binarystore::IsPasswordInPasswordStore(const SecureArrayT<WCHAR> &password)
{
	SecureArrayT<BYTE> hash = GetHashFromPassword(password);

	return IsHashInPasswordStore(hash);
}

bool binarystore::IsPasswordInWordStore(const SecureArrayT<WCHAR> &password)
{
	SecureArrayT<BYTE> hash = GetHashFromPassword(password);

	return IsHashInWordStore(hash);
}

bool binarystore::IsHashInPasswordStore(const SecureArrayT<BYTE> &hash)
{
	std::wstring path = GetPasswordStoreFileName(GetRangeFromHash(hash));

	return IsHashInBinaryFile(path, hash);
}

bool binarystore::IsHashInWordStore(const SecureArrayT<BYTE> &hash)
{
	std::wstring path = GetWordStoreFileName(GetRangeFromHash(hash));

	return IsHashInBinaryFile(path, hash);
}

std::wstring binarystore::GetPasswordStoreFileName(const std::wstring &range) const
{
	return CombinePath(this->storePathPasswordStore, range + L".db");
}

std::wstring binarystore::GetWordStoreFileName(const std::wstring &range) const
{
	return CombinePath(this->storePathWordStore, range + L".db");
}

bool binarystore::IsHashInBinaryFile(const std::wstring &filename, const SecureArrayT<BYTE> &hashBytes) const
{
	// Debug output is fixed text only. The range file name and row number reveal part of the password hash.
	OutputDebugString(L"Searching store");

	// Delete sharing lets the range file be replaced while it is open here
	const HANDLE file = CreateFile(filename.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (file == INVALID_HANDLE_VALUE)
	{
		const DWORD error = GetLastError();

		// A range file or range folder that does not exist means the hash is not in the store, provided the store folder itself is still there
		if (error == ERROR_FILE_NOT_FOUND || (error == ERROR_PATH_NOT_FOUND && DirectoryExists(this->storeBasePath)))
		{
			return false;
		}

		// A folder with the name of a range file is not a range file
		if (error == ERROR_ACCESS_DENIED && DirectoryExists(filename))
		{
			return false;
		}

		ThrowStoreError(error, "Failed to open the store file");
	}

	const std::unique_ptr<void, decltype(&CloseHandle)> fileGuard(file, &CloseHandle);

	LARGE_INTEGER length{};

	if (!GetFileSizeEx(file, &length))
	{
		ThrowStoreError(GetLastError(), "Failed to get the size of the store file");
	}

	if (length.QuadPart % this->hashSize != 0)
	{
		throw std::invalid_argument("The hash store is corrupted");
	}

	const BYTE* toFind = hashBytes + this->hashOffset;

	LONGLONG firstRow = 0, currentRow = 0;
	LONGLONG lastRow = (length.QuadPart / this->hashSize) - 1;

	SecureArrayT<BYTE> rowData(this->hashSize);

	while (firstRow <= lastRow)
	{
		currentRow = firstRow + ((lastRow - firstRow) / 2);

		LARGE_INTEGER position{};
		position.QuadPart = currentRow * this->hashSize;
		OVERLAPPED offset{};
		offset.Offset = position.LowPart;
		offset.OffsetHigh = position.HighPart;
		DWORD bytesRead = 0;

		if (!ReadFile(file, rowData.get(), this->hashSize, &bytesRead, &offset))
		{
			ThrowStoreError(GetLastError(), "Failed to read the store file");
		}

		if (bytesRead != static_cast<DWORD>(this->hashSize))
		{
			ThrowStoreError(ERROR_HANDLE_EOF, "The store file ended before a full row was read");
		}

		int result = memcmp(rowData.get(), toFind, this->hashSize);

		if (result < 0)
		{
			firstRow = currentRow + 1;
		}
		else if (result > 0)
		{
			lastRow = currentRow - 1;
		}
		else
		{
			OutputDebugString(L"Hash found");
			return true;
		}
	}

	OutputDebugString(L"Hash not found");
	return false;
}

void binarystore::ThrowStoreError(DWORD error, const char* message) const
{
	// Report the store folder only. The range file name reveals part of the password hash.
	eventlog::getInstance().logw(EVENTLOG_ERROR_TYPE, MSG_STOREERROR, 2, std::to_wstring(error).c_str(), this->storeBasePath.c_str());
	throw std::system_error(error, std::system_category(), message);
}
