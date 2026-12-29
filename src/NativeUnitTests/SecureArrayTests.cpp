#include "stdafx.h"
#include "CppUnitTest.h"
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <vector>
using namespace Microsoft::VisualStudio::CppUnitTestFramework;

namespace NativeUnitTests
{
	namespace
	{
		const size_t GuardSize = 16;
		const BYTE GuardPattern = 0xCC;
		const BYTE FillPattern = 0xA5;

		void* allocatedBlock = nullptr;
		size_t allocatedSize = 0;
		size_t releaseCount = 0;
		std::vector<BYTE> releasedContents;

		// An array element the same size as WCHAR. Its class-level array allocation
		// functions poison new allocations, add guard bytes after each block, and
		// copy the block (including the guard bytes) just before it is freed. This
		// lets a test see what SecureArrayT left in memory when the shared deleter ran.
		struct TrackedWideChar
		{
			WCHAR value;

			static void* operator new[](size_t size)
			{
				BYTE* block = static_cast<BYTE*>(::operator new(size + GuardSize));
				if (size > 0)
				{
					memset(block, FillPattern, size);
				}
				memset(block + size, GuardPattern, GuardSize);

				allocatedBlock = block;
				allocatedSize = size;

				return block;
			}

			static void operator delete[](void* block) noexcept
			{
				if (block == nullptr)
				{
					return;
				}

				const BYTE* bytes = static_cast<const BYTE*>(block);
				releasedContents.assign(bytes, bytes + allocatedSize + GuardSize);
				++releaseCount;

				::operator delete(block);
			}
		};

		static_assert(sizeof(TrackedWideChar) == sizeof(WCHAR), "TrackedWideChar must be the same size as WCHAR");
		static_assert(!std::is_copy_assignable<SecureArrayT<WCHAR>>::value, "SecureArrayT must not be copy-assignable");
		static_assert(!std::is_move_assignable<SecureArrayT<WCHAR>>::value, "SecureArrayT must not be move-assignable");
		static_assert(!std::is_constructible<SecureArrayT<WCHAR>, WCHAR*, int>::value, "SecureArrayT must not be constructible from a raw pointer");
		static_assert(!std::is_convertible<int, SecureArrayT<WCHAR>>::value, "SecureArrayT size constructor must be explicit");
		static_assert(std::is_nothrow_copy_constructible<SecureArrayT<WCHAR>>::value, "SecureArrayT must be nothrow copy-constructible");
		static_assert(std::is_nothrow_move_constructible<SecureArrayT<WCHAR>>::value, "SecureArrayT must be nothrow move-constructible");
	}

	TEST_CLASS(SecureArrayTests)
	{
	public:

		TEST_METHOD_INITIALIZE(ResetTracking)
		{
			allocatedBlock = nullptr;
			allocatedSize = 0;
			releaseCount = 0;
			releasedContents.clear();
		}

		TEST_METHOD(DestructorZeroesEveryByteOfWideCharBuffer)
		{
			const int elementCount = 16;
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);

			ReleaseFilledArray(elementCount);

			AssertBufferZeroedAndGuardsIntact(bufferSize);
		}

		TEST_METHOD(DestructorDoesNotWritePastEndOfWideCharBuffer)
		{
			const int elementCount = 16;
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);

			ReleaseFilledArray(elementCount);

			for (size_t i = bufferSize; i < bufferSize + GuardSize; i++)
			{
				std::wstring message = L"Guard byte " + std::to_wstring(i - bufferSize) + L" was overwritten";
				Assert::AreEqual(static_cast<int>(GuardPattern), static_cast<int>(releasedContents[i]), message.c_str());
			}
		}

		TEST_METHOD(NewBufferIsZeroInitializedOnAllocation)
		{
			const int elementCount = 16;
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);

			SecureArrayT<TrackedWideChar> array(elementCount);
			const BYTE* liveBytes = reinterpret_cast<const BYTE*>(array.get());

			for (size_t i = 0; i < bufferSize; i++)
			{
				std::wstring message = L"Allocated byte " + std::to_wstring(i) + L" was not zero-initialized";
				Assert::AreEqual(0, static_cast<int>(liveBytes[i]), message.c_str());
			}
		}

		TEST_METHOD(SharedCopyDefersZeroAndDeleteUntilLastOwnerDestroyed)
		{
			const int elementCount = 16;
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);

			{
				SecureArrayT<TrackedWideChar> primary(elementCount);
				Assert::AreEqual(elementCount, primary.getSize());
				memset(primary.get(), FillPattern, bufferSize);

				{
					SecureArrayT<TrackedWideChar> second(primary);
					SecureArrayT<TrackedWideChar> third(second);

					Assert::IsTrue(second.get() == primary.get(), L"Copied SecureArrayT did not share the underlying buffer");
					Assert::IsTrue(third.get() == primary.get(), L"Transitive copy did not share the underlying buffer");
					Assert::AreEqual(elementCount, second.getSize());
					Assert::AreEqual(elementCount, third.getSize());
				}

				Assert::AreEqual(static_cast<size_t>(0), releaseCount, L"Shared buffer was freed before the last owner went out of scope");
				AssertLiveBufferMatchesPattern(primary.get(), bufferSize, FillPattern);
			}

			Assert::AreEqual(static_cast<size_t>(1), releaseCount, L"Shared buffer should be released exactly once");
			AssertBufferZeroedAndGuardsIntact(bufferSize);
		}

		TEST_METHOD(CopyOutlivingOriginalZeroesAndReleasesOnceWhenCopyDestroyed)
		{
			const int elementCount = 16;
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);

			{
				SecureArrayT<TrackedWideChar> survivingCopy = CreateFilledCopyFromDestroyedOriginal(elementCount);

				Assert::AreEqual(static_cast<size_t>(0), releaseCount, L"Buffer was freed when original went out of scope despite surviving copy");
				Assert::IsTrue(survivingCopy.get() == allocatedBlock, L"Surviving copy lost original buffer pointer");
				Assert::AreEqual(elementCount, survivingCopy.getSize());
				AssertLiveBufferMatchesPattern(survivingCopy.get(), bufferSize, FillPattern);
			}

			Assert::AreEqual(static_cast<size_t>(1), releaseCount, L"Shared buffer should be released exactly once");
			AssertBufferZeroedAndGuardsIntact(bufferSize);
		}

		TEST_METHOD(MoveConstructorTransfersOwnershipAndZeroesOnce)
		{
			const int elementCount = 16;
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);

			{
				SecureArrayT<TrackedWideChar> original(elementCount);
				memset(original.get(), FillPattern, bufferSize);

				SecureArrayT<TrackedWideChar> moved(std::move(original));

				Assert::IsNull(original.get(), L"Moved-from SecureArrayT retained raw pointer");
				Assert::AreEqual(0, original.getSize(), L"Moved-from SecureArrayT retained non-zero size");
				Assert::AreEqual(static_cast<size_t>(0), releaseCount, L"Move construction prematurely released buffer");

				Assert::IsTrue(moved.get() == allocatedBlock, L"Moved-into SecureArrayT did not receive buffer pointer");
				Assert::AreEqual(elementCount, moved.getSize());
				AssertLiveBufferMatchesPattern(moved.get(), bufferSize, FillPattern);
			}

			Assert::AreEqual(static_cast<size_t>(1), releaseCount, L"Moved buffer should be released exactly once");
			AssertBufferZeroedAndGuardsIntact(bufferSize);
		}

		TEST_METHOD(ZeroLengthArrayReleasesCleanlyWithoutTouchingGuardBytes)
		{
			{
				SecureArrayT<TrackedWideChar> empty(0);
				Assert::AreEqual(0, empty.getSize());
			}

			Assert::AreEqual(static_cast<size_t>(1), releaseCount, L"Zero-length buffer should be released once");
			Assert::AreEqual(static_cast<size_t>(0), allocatedSize);
			AssertBufferZeroedAndGuardsIntact(0);
		}

		TEST_METHOD(NegativeSizeThrowsInvalidArgumentWithoutAllocating)
		{
			Assert::ExpectException<std::invalid_argument>([]()
			{
				SecureArrayT<TrackedWideChar> invalid(-1);
			});

			Assert::IsNull(allocatedBlock, L"Negative size should not allocate a buffer");
			Assert::AreEqual(static_cast<size_t>(0), releaseCount, L"Negative size should not invoke deleter");
		}

	private:

		static SecureArrayT<TrackedWideChar> CreateFilledCopyFromDestroyedOriginal(const int elementCount)
		{
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);
			SecureArrayT<TrackedWideChar> original(elementCount);
			memset(original.get(), FillPattern, bufferSize);

			SecureArrayT<TrackedWideChar> copy(original);
			return copy;
		}

		static void AssertLiveBufferMatchesPattern(const TrackedWideChar* buffer, const size_t bufferSize, const BYTE expectedByte)
		{
			const BYTE* bytes = reinterpret_cast<const BYTE*>(buffer);
			for (size_t i = 0; i < bufferSize; i++)
			{
				std::wstring message = L"Live buffer byte " + std::to_wstring(i) + L" was unexpectedly modified";
				Assert::AreEqual(static_cast<int>(expectedByte), static_cast<int>(bytes[i]), message.c_str());
			}
		}

		static void AssertBufferZeroedAndGuardsIntact(const size_t bufferSize)
		{
			Assert::AreEqual(bufferSize + GuardSize, releasedContents.size(), L"Captured block size mismatch");

			for (size_t i = 0; i < bufferSize; i++)
			{
				std::wstring message = L"Byte " + std::to_wstring(i) + L" of " + std::to_wstring(bufferSize) + L" was not zeroed";
				Assert::AreEqual(0, static_cast<int>(releasedContents[i]), message.c_str());
			}

			for (size_t i = bufferSize; i < bufferSize + GuardSize; i++)
			{
				std::wstring message = L"Guard byte " + std::to_wstring(i - bufferSize) + L" was overwritten";
				Assert::AreEqual(static_cast<int>(GuardPattern), static_cast<int>(releasedContents[i]), message.c_str());
			}
		}

		// Creates a SecureArrayT, fills every byte of its buffer with a non-zero
		// pattern, then lets it go out of scope so that its destructor runs.
		static void ReleaseFilledArray(const int elementCount)
		{
			const size_t bufferSize = elementCount * sizeof(TrackedWideChar);

			{
				SecureArrayT<TrackedWideChar> array(elementCount);

				Assert::IsTrue(array.get() == allocatedBlock, L"The array elements do not start at the allocated block");
				Assert::AreEqual(bufferSize, allocatedSize);

				memset(array.get(), FillPattern, bufferSize);
			}

			Assert::AreEqual(static_cast<size_t>(1), releaseCount, L"The buffer was not released once");
			Assert::AreEqual(bufferSize + GuardSize, releasedContents.size(), L"The buffer was not released");
		}
	};
}
