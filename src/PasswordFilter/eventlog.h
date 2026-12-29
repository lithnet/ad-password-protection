#pragma once
#include <atomic>
#include <mutex>

class eventlog
{
public:
	static constexpr int MaxInsertStrings = 16;

	void logw(const WORD &severity, const DWORD &eventID, const int argCount, ...) noexcept;
	void log(const WORD &severity, const DWORD &eventID, const int argCount, ...) noexcept;

	static eventlog& getInstance()
	{
		static eventlog instance;
		return instance;
	}
	
	static void init() noexcept;
	static void writeToFileLog(const std::wstring& message);
	static void writeToFileLog(const std::string& message);

	eventlog(eventlog const&) = delete;
	void operator=(eventlog const&) = delete;

private:
	static HANDLE getHandle() noexcept;
	static std::atomic<HANDLE> hlog;
	static std::mutex lock;

	eventlog();
	~eventlog();
};


