#include "HkdfSha256.h"

#include <iomanip>
#include <iostream>
#include <string>

using crypto::HkdfSha256;
using crypto::HkdfStatus;
using Bytes = HkdfSha256::Bytes;

static void printHex(const std::string& label, const Bytes& data)
{
	std::cout << label << " (" << data.size() << " bytes): ";
	for (auto b : data)
	{
		std::cout << std::hex << std::setw(2) << std::setfill('0')
				  << static_cast<int>(b);
	}
	std::cout << std::dec << "\n";
}

Bytes hkdfExpandLabel(const Bytes& secret,
		      const std::string& label,
		      const Bytes& context,
		      std::size_t outLen,
		      HkdfStatus& statusOut)
{
	Bytes info;

	const std::uint16_t lengthField = static_cast<std::uint16_t>(outLen);
	// length (2 bytes, network byte order)
	info.push_back(static_cast<std::uint8_t>((lengthField >> 8) & 0xff));
	info.push_back(static_cast<std::uint8_t>(lengthField & 0xff));

	const std::string fullLabel = "tls13 " + label;
	if (fullLabel.size() > 255 || context.size() > 255)
	{
		statusOut = HkdfStatus::InvalidOutputLength;
		return {};
	}

	info.push_back(static_cast<std::uint8_t>(fullLabel.size()));
	info.insert(info.end(), fullLabel.begin(), fullLabel.end());

	info.push_back(static_cast<std::uint8_t>(context.size()));
	info.insert(info.end(), context.begin(), context.end());

	Bytes okm;
	statusOut = HkdfSha256::expand(secret, info, outLen, okm);
	return okm;
}

static void printStatusError(const char* where, HkdfStatus status)
{
	std::cerr << where << " failed: ";
	switch (status)
	{
	case HkdfStatus::Ok:
		std::cerr << "Ok (no error)\n";
		break;
	case HkdfStatus::InvalidOutputLength:
		std::cerr << "Invalid output length\n";
		break;
	case HkdfStatus::HmacFailed:
		std::cerr << "HMAC failed\n";
		break;
	}
}

int main()
{
	// Имитация "sharedSecret" от ECDHE
	Bytes sharedSecret = {0x01, 0x02, 0x03, 0x04, 0x05};

	// В реальном TLS 1.3 salt берётся из предыдущих секретов.
	Bytes salt = {0xa0, 0xa1, 0xa2, 0xa3};

	Bytes earlySecret;
	HkdfStatus status = HkdfSha256::extract(salt, sharedSecret, earlySecret);
	if (status != HkdfStatus::Ok)
	{
		printStatusError("HKDF-Extract", status);
		return 1;
	}

	printHex("early_secret", earlySecret);

	// 2. Из него "выводим" client/server handshake traffic secrets.
	Bytes emptyContext;

	constexpr std::size_t trafficSecretLen = HkdfSha256::HashLen;

	HkdfStatus statusClient = HkdfStatus::Ok;
	HkdfStatus statusServer = HkdfStatus::Ok;

	Bytes clientHandshakeSecret =
		hkdfExpandLabel(earlySecret, "c hs traffic", emptyContext,
						trafficSecretLen, statusClient);
	if (statusClient != HkdfStatus::Ok)
	{
		printStatusError("hkdfExpandLabel(client)", statusClient);
		return 1;
	}

	Bytes serverHandshakeSecret =
		hkdfExpandLabel(earlySecret, "s hs traffic", emptyContext,
						trafficSecretLen, statusServer);
	if (statusServer != HkdfStatus::Ok)
	{
		printStatusError("hkdfExpandLabel(server)", statusServer);
		return 1;
	}

	printHex("client_handshake_traffic_secret", clientHandshakeSecret);
	printHex("server_handshake_traffic_secret", serverHandshakeSecret);

	return 0;
}

