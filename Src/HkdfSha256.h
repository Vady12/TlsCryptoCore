#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace crypto
{

enum class HkdfStatus
{
	Ok = 0,
	InvalidOutputLength,
	HmacFailed,
};

class HkdfSha256
{
public:
	static constexpr std::size_t HashLen = 32; // SHA-256 output size in bytes

	using Bytes = std::vector<std::uint8_t>;

	/// RFC 5869:
	/// - Если salt пустой, используется строка из HashLen нулевых байт.
	/// - Длина результата всегда HashLen.
	///
	/// Возврат:
	/// - HkdfStatus::Ok при успехе;
	/// - HkdfStatus::HmacFailed при ошибке HMAC.
	static HkdfStatus extract(const Bytes& salt,
				  const Bytes& ikm,
				  Bytes& prkOut);

	/// RFC 5869:
	/// - L <= 255 * HashLen (иначе возвращается HkdfStatus::InvalidOutputLength).
	/// - info может быть пустым.
	/// - Длина результата = outLen.
	///
	/// Возврат:
	/// - HkdfStatus::Ok при успехе;
	/// - HkdfStatus::InvalidOutputLength если L слишком велико;
	/// - HkdfStatus::HmacFailed при ошибке HMAC.
	static HkdfStatus expand(const Bytes& prk,
				 const Bytes& info,
				 std::size_t outLen,
				 Bytes& okmOut);
};

} // namespace crypto

