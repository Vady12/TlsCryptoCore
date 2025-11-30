#include "HkdfSha256.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace crypto
{

HkdfStatus HkdfSha256::extract(const Bytes& salt,
			       const Bytes& ikm,
			       Bytes& prkOut)
{
	Bytes realSalt;
	if (salt.empty())
		realSalt.assign(HashLen, 0);
	else
		realSalt = salt;

	prkOut.resize(HashLen);
	unsigned int len = 0;

	unsigned char* res = HMAC(
		EVP_sha256(),
		realSalt.data(),
		static_cast<int>(realSalt.size()),
		ikm.data(),
		ikm.size(),
		prkOut.data(),
		&len
	);

	if (res == nullptr || len != HashLen)
	{
		return HkdfStatus::HmacFailed;
	}

	return HkdfStatus::Ok;
}

HkdfStatus HkdfSha256::expand(const Bytes& prk,
			      const Bytes& info,
			      std::size_t outLen,
			      Bytes& okmOut)
{
	okmOut.clear();

	if (outLen == 0)
		return HkdfStatus::Ok;

	// RFC 5869: L must be <= 255 * HashLen
	constexpr std::size_t maxOkmLen = 255 * HashLen;
	if (outLen > maxOkmLen)
		return HkdfStatus::InvalidOutputLength;

	okmOut.reserve(outLen);

	Bytes previous; // T(i-1)
	const std::size_t nBlocks = (outLen + HashLen - 1) / HashLen; // ceil(L/HashLen)

	for (std::size_t i = 1; i <= nBlocks; ++i)
	{
		// RFC 5869:
		// T(i) = HMAC(PRK, T(i-1) | info | i)
		Bytes data;
		data.reserve(previous.size() + info.size() + 1);
		data.insert(data.end(), previous.begin(), previous.end());
		data.insert(data.end(), info.begin(), info.end());
		data.push_back(static_cast<std::uint8_t>(i));

		Bytes t(HashLen);
		unsigned int len = 0;

		unsigned char* res = HMAC(
			EVP_sha256(),
			prk.data(),
			static_cast<int>(prk.size()),
			data.data(),
			data.size(),
			t.data(),
			&len
		);

		if (res == nullptr || len != HashLen)
			return HkdfStatus::HmacFailed;

		previous = std::move(t);

		const std::size_t remain = outLen - okmOut.size();
		const std::size_t toCopy = remain < HashLen ? remain : HashLen;
		okmOut.insert(okmOut.end(),
			      previous.begin(),
			     previous.begin() + static_cast<long>(toCopy));
	}

	return HkdfStatus::Ok;
}

} // namespace crypto

