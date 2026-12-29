#pragma once
#include <cstddef>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <windows.h>

template <class T>
class SecureArrayT
{
	static_assert(std::is_trivially_destructible<T>::value, "SecureArrayT requires a trivially destructible element type");
	static_assert(!std::is_const<T>::value, "SecureArrayT element type cannot be const");

private:
	struct SecureDeleter
	{
		SIZE_T byteSize;

		void operator()(T* ptr) const noexcept
		{
			if (ptr != nullptr)
			{
				if (this->byteSize > 0)
				{
					SecureZeroMemory(ptr, this->byteSize);
				}

				delete[] ptr;
			}
		}
	};

protected:
	int size;
	std::shared_ptr<T[]> internalptr;

public:
	SecureArrayT(T* item, const int size) = delete;

	explicit SecureArrayT(const int size)
		: size(size)
	{
		if (size < 0 || static_cast<SIZE_T>(size) > (static_cast<SIZE_T>(-1) / sizeof(T)))
		{
			throw std::invalid_argument("Invalid SecureArrayT size");
		}

		const size_t elementCount = static_cast<size_t>(size);
		const SIZE_T byteSize = static_cast<SIZE_T>(elementCount) * sizeof(T);
		this->internalptr = std::shared_ptr<T[]>(new T[elementCount](), SecureDeleter{ byteSize });
	}

	SecureArrayT(const SecureArrayT& p) noexcept = default;

	SecureArrayT(SecureArrayT&& p) noexcept
		: size(p.size), internalptr(std::move(p.internalptr))
	{
		p.size = 0;
	}

	SecureArrayT& operator=(const SecureArrayT&) = delete;
	SecureArrayT& operator=(SecureArrayT&&) = delete;

	~SecureArrayT() = default;

	T* get() const noexcept
	{
		return this->internalptr.get();
	}

	int getSize() const noexcept
	{
		return this->size;
	}

	operator T*() const noexcept
	{
		return this->internalptr.get();
	}
};
