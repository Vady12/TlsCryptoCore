#include "HkdfSha256.h"

#include <cassert>
#include <iostream>

using crypto::HkdfSha256;
using crypto::HkdfStatus;
using Bytes = HkdfSha256::Bytes;

static Bytes makeBytes(std::initializer_list<std::uint8_t> init)
{
	return Bytes(init);
}

static void testExtractProducesFixedLength()
{
	Bytes salt = makeBytes({0x00, 0x01, 0x02});
	Bytes ikm  = makeBytes({0x10, 0x11, 0x12, 0x13});

	Bytes prk;
	HkdfStatus status = HkdfSha256::extract(salt, ikm, prk);
	assert(status == HkdfStatus::Ok);
	assert(prk.size() == HkdfSha256::HashLen);

	Bytes prkEmptySalt;
	status = HkdfSha256::extract(Bytes{}, ikm, prkEmptySalt); // пустой salt
	assert(status == HkdfStatus::Ok);
	assert(prkEmptySalt.size() == HkdfSha256::HashLen);
}

static void testExpandLengthAndDeterminism()
{
	Bytes salt = makeBytes({0x01, 0x02});
	Bytes ikm  = makeBytes({0x0a, 0x0b, 0x0c});

	Bytes prk;
	HkdfStatus status = HkdfSha256::extract(salt, ikm, prk);
	assert(status == HkdfStatus::Ok);

	Bytes info = makeBytes({0x99, 0x98});

	// Проверяем длину
	std::size_t outLen = 42;
	Bytes okm1;
	status = HkdfSha256::expand(prk, info, outLen, okm1);
	assert(status == HkdfStatus::Ok);
	assert(okm1.size() == outLen);

	// Детерминированность
	Bytes okm2;
	status = HkdfSha256::expand(prk, info, outLen, okm2);
	assert(status == HkdfStatus::Ok);
	assert(okm1 == okm2);
}

static void testExpandDifferentInfoProducesDifferentOkm()
{
	Bytes salt = makeBytes({0xaa, 0xbb, 0xcc});
	Bytes ikm  = makeBytes({0x01, 0x02, 0x03, 0x04});

	Bytes prk;
	HkdfStatus status = HkdfSha256::extract(salt, ikm, prk);
	assert(status == HkdfStatus::Ok);

	Bytes info1 = makeBytes({0x10});
	Bytes info2 = makeBytes({0x20});

	std::size_t outLen = 32;

	Bytes okm1;
	status = HkdfSha256::expand(prk, info1, outLen, okm1);
	assert(status == HkdfStatus::Ok);

	Bytes okm2;
	status = HkdfSha256::expand(prk, info2, outLen, okm2);
	assert(status == HkdfStatus::Ok);

	assert(okm1 != okm2);
}

static void testExpandZeroLengthOkm()
{
	Bytes prk(HkdfSha256::HashLen, 0x01);
	Bytes info;

	Bytes okm;
	HkdfStatus status = HkdfSha256::expand(prk, info, 0, okm);
	assert(status == HkdfStatus::Ok);
	assert(okm.empty());
}

static void testExpandTooLargeOutputFails()
{
	Bytes prk(HkdfSha256::HashLen, 0x01);
	Bytes info;

	const std::size_t tooLarge =
		static_cast<std::size_t>(255u) * HkdfSha256::HashLen + 1u;

	Bytes okm;
	HkdfStatus status = HkdfSha256::expand(prk, info, tooLarge, okm);
	assert(status == HkdfStatus::InvalidOutputLength);
}

int main()
{
	testExtractProducesFixedLength();
	testExpandLengthAndDeterminism();
	testExpandDifferentInfoProducesDifferentOkm();
	testExpandZeroLengthOkm();
	testExpandTooLargeOutputFails();

	std::cout << "All HKDF-SHA256 tests passed\n";
	return 0;
}

