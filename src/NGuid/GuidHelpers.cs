using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace NGuid;

/// <summary>
/// Provides helper methods for working with <see cref="Guid"/>.
/// </summary>
public static class GuidHelpers
{
	/// <summary>
	/// Creates a name-based UUID using the algorithm from <a href="https://www.rfc-editor.org/rfc/rfc9562#name-name-based-uuid-generation">RFC 9562, section 6.5</a>.
	/// </summary>
	/// <param name="namespaceId">The ID of the namespace.</param>
	/// <param name="name">The name (within that namespace). This string will be converted to UTF-8
	/// bytes then hashed to create the UUID. It must not contain unpaired surrogates.</param>
	/// <param name="version">The version number of the UUID to create; this value must be either
	/// 3 (for MD5 hashing) or 5 (for SHA-1 hashing).</param>
	/// <returns>A UUID derived from the namespace and name.</returns>
#if NET6_0_OR_GREATER
	[SkipLocalsInit]
#endif
	public static Guid CreateFromName(Guid namespaceId, string name, int version = 5)
	{
#if NET6_0_OR_GREATER
		ArgumentNullException.ThrowIfNull(name);
#else
		if (name is null)
			throw new ArgumentNullException(nameof(name));
#endif
		ValidateVersion(version);

		// convert the name to a sequence of octets (as defined by the standard or conventions of its namespace) (step 3)
		// ASSUME: UTF-8 encoding is always appropriate
		// (invalid UTF-16 is rejected rather than replaced with U+FFFD so that different names can't produce the same UUID)
#if NET6_0_OR_GREATER
		int nameLength;
		try
		{
			nameLength = s_strictUtf8.GetByteCount(name);
		}
#else
		byte[] nameBytes;
		try
		{
			nameBytes = s_strictUtf8.GetBytes(name);
		}
#endif
		catch (EncoderFallbackException ex)
		{
			throw new ArgumentException("The name cannot be converted to UTF-8.", nameof(name), ex);
		}

#if NET6_0_OR_GREATER
		// encode the name directly into the buffer that will be hashed, after the space for the namespace ID
		Span<byte> buffer = nameLength < 500 ? stackalloc byte[16 + nameLength + 20] : new byte[16 + nameLength + 20];
		s_strictUtf8.GetBytes(name.AsSpan(), buffer[16..^20]);
		return CreateFromNameBuffer(namespaceId, buffer, version);
#else
		return CreateFromName(namespaceId, nameBytes, version);
#endif
	}

	/// <summary>
	/// Creates a name-based UUID using the algorithm from <a href="https://www.rfc-editor.org/rfc/rfc9562#name-name-based-uuid-generation">RFC 9562, section 6.5</a>.
	/// </summary>
	/// <param name="namespaceId">The ID of the namespace.</param>
	/// <param name="name">The name (within that namespace).</param>
	/// <param name="version">The version number of the UUID to create; this value must be either
	/// 3 (for MD5 hashing) or 5 (for SHA-1 hashing).</param>
	/// <returns>A UUID derived from the namespace and name.</returns>
	public static Guid CreateFromName(Guid namespaceId, byte[] name, int version = 5)
	{
#if NET6_0_OR_GREATER
		ArgumentNullException.ThrowIfNull(name);
		return CreateFromName(namespaceId, name.AsSpan(), version);
#else
		if (name is null)
			throw new ArgumentNullException(nameof(name));
		ValidateVersion(version);

		// convert the namespace UUID to network order (step 3)
		var namespaceBytes = new byte[16];
		WriteBigEndian(namespaceId, namespaceBytes);

		// compute the hash of the namespace ID concatenated with the name (step 4)
#pragma warning disable CA5350 // Do Not Use Weak Cryptographic Algorithms
#pragma warning disable CA5351 // Do Not Use Broken Cryptographic Algorithms
		byte[] hash;
		using (var algorithm = version == 3 ? (HashAlgorithm) MD5.Create() : SHA1.Create())
		{
			algorithm.TransformBlock(namespaceBytes, 0, namespaceBytes.Length, null, 0);
			algorithm.TransformBlock(name, 0, name.Length, null, 0);
			algorithm.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
			hash = algorithm.Hash;
		}
#pragma warning restore CA5351 // Do Not Use Broken Cryptographic Algorithms
#pragma warning restore CA5350 // Do Not Use Weak Cryptographic Algorithms

		// copy the first 16 bytes of the hash to the new GUID, setting the version (step 8) and variant (step 10) bits (steps 5-13)
		return CreateGuid(hash, version);
#endif
	}

	/// <summary>
	/// Creates a name-based UUID using the algorithm from <a href="https://www.rfc-editor.org/rfc/rfc9562#name-name-based-uuid-generation">RFC 9562, section 6.5</a>.
	/// </summary>
	/// <param name="namespaceId">The ID of the namespace.</param>
	/// <param name="name">The name (within that namespace).</param>
	/// <param name="version">The version number of the UUID to create; this value must be either
	/// 3 (for MD5 hashing) or 5 (for SHA-1 hashing).</param>
	/// <returns>A UUID derived from the namespace and name.</returns>
#if NET6_0_OR_GREATER
	[SkipLocalsInit]
#endif
	public static Guid CreateFromName(Guid namespaceId, ReadOnlySpan<byte> name, int version = 5)
	{
		// see https://github.com/LogosBible/Logos.Utility/blob/master/src/Logos.Utility/GuidUtility.cs and https://faithlife.codes/blog/2011/04/generating_a_deterministic_guid/ for the original version of this code
		ValidateVersion(version);

#if NET6_0_OR_GREATER
		Span<byte> buffer = name.Length < 500 ? stackalloc byte[16 + name.Length + 20] : new byte[16 + name.Length + 20];
		name.CopyTo(buffer[16..]);
		return CreateFromNameBuffer(namespaceId, buffer, version);
#else
		return CreateFromName(namespaceId, name.ToArray(), version);
#endif
	}

#if NET6_0_OR_GREATER
	// Creates a name-based UUID from 'buffer', which holds 16 bytes of space for the namespace ID, then the name, then 20 bytes of space for the hash.
	private static Guid CreateFromNameBuffer(Guid namespaceId, Span<byte> buffer, int version)
	{
		// convert the namespace UUID to network order (step 3)
		WriteBigEndian(namespaceId, buffer);

		// compute the hash of the namespace ID concatenated with the name (step 4)
#pragma warning disable CA5350 // Do Not Use Weak Cryptographic Algorithms
#pragma warning disable CA5351 // Do Not Use Broken Cryptographic Algorithms
		var success = version == 3
			? MD5.TryHashData(buffer[..^20], buffer[^20..], out var bytesWritten)
			: SHA1.TryHashData(buffer[..^20], buffer[^20..], out bytesWritten);
		if (!success || bytesWritten < 16)
			throw new InvalidOperationException("Failed to hash data");
#pragma warning restore CA5351 // Do Not Use Broken Cryptographic Algorithms
#pragma warning restore CA5350 // Do Not Use Weak Cryptographic Algorithms

		// copy the first 16 bytes of the hash to the new GUID, setting the version (step 8) and variant (step 10) bits (steps 5-13)
		return CreateGuid(buffer[^20..], version);
	}
#endif

	/// <summary>
	/// Creates a new Version 6 UUID based on the current time and a random node ID.
	/// </summary>
	/// <returns>A new Version 6 UUID based on the current time and a random node ID.</returns>
	/// <remarks>UUIDs are ordered by their timestamp, which has 100-nanosecond precision but is limited by the
	/// resolution of the system clock (as coarse as 1 to 16 milliseconds on .NET Framework). UUIDs created within the
	/// same clock tick, or after the system clock moves backwards, are not guaranteed to sort in the order they were created.</remarks>
	public static Guid CreateVersion6() =>
		CreateVersion6(DateTimeOffset.UtcNow, paramName: null);

#if NET8_0_OR_GREATER
	/// <summary>
	/// Creates a new Version 6 UUID based on the timestamp returned from <paramref name="timeProvider"/> and a random node ID.
	/// </summary>
	/// <param name="timeProvider">A <see cref="TimeProvider"/> that can provide the current UTC time.</param>
	/// <returns>A new Version 6 UUID based on the specified time and a random node ID.</returns>
	/// <remarks>UUIDs are ordered by their 100-nanosecond timestamp. UUIDs created from the same timestamp, or after
	/// <paramref name="timeProvider"/> returns an earlier time, are not guaranteed to sort in the order they were created.</remarks>
	public static Guid CreateVersion6(TimeProvider timeProvider)
	{
		ArgumentNullException.ThrowIfNull(timeProvider);
		return CreateVersion6(timeProvider.GetUtcNow(), nameof(timeProvider));
	}
#endif

	/// <summary>
	/// Creates a new Version 6 UUID from the specified timestamp.
	/// </summary>
	/// <param name="timestamp">The timestamp to be used to fill the <c>time_high</c>, <c>time_mid</c>, and <c>time_low</c> fields of the UUID.</param>
	/// <param name="paramName">The name of the public method's parameter that supplied <paramref name="timestamp"/>, if any.</param>
	/// <returns>A new time-based Version 6 UUID.</returns>
#if NET6_0_OR_GREATER
	[SkipLocalsInit]
#endif
	private static Guid CreateVersion6(DateTimeOffset timestamp, string? paramName)
	{
		// UUID v1 and v6 use a 60-bit timestamp
		var ticks = (timestamp.UtcDateTime - s_gregorianEpoch).Ticks;
		if (ticks is < 0 or >= 1L << 60)
			throw new ArgumentOutOfRangeException(paramName, timestamp, "The timestamp must be between 15 October 1582 and 31 March 5236.");

		// use the timestamp as the first three fields in the UUID
		var timeHigh = (uint) (ticks >> 28);
		var timeMid = (ushort) (ticks >> 12);
		var timeLow = (ushort) ((ticks & 0xFFF) | 0x6000u);

		// "The clock sequence and node bits SHOULD be reset to a pseudo-random value for each new UUIDv6 generated"
#if NET6_0_OR_GREATER
		Span<byte> bytes = stackalloc byte[8];
		RandomNumberGenerator.Fill(bytes);
#else
		var bytes = new byte[8];
		s_rng.GetBytes(bytes);
#endif

		// "implementations MUST set the least significant bit of the first octet of the Node ID to 1" (RFC 9562 section 6.10)
		return new Guid(timeHigh, timeMid, timeLow,
			(byte) (bytes[0] & 0x3F | 0x80), bytes[1], (byte) (bytes[2] | 0x01), bytes[3],
			bytes[4], bytes[5], bytes[6], bytes[7]);
	}

	/// <summary>
	/// Creates a Version 6 UUID from a Version 1 UUID.
	/// </summary>
	/// <param name="guid">The Version 1 UUID to convert.</param>
	/// <returns>A UUID in Version 6 format, with the timestamp in MSB order.</returns>
#if NET6_0_OR_GREATER
	[SkipLocalsInit]
#endif
	public static Guid CreateVersion6FromVersion1(Guid guid)
	{
#if NET6_0_OR_GREATER
		Span<byte> guidBytes = stackalloc byte[16];
		guid.TryWriteBytes(guidBytes);
#else
		var guidBytes = guid.ToByteArray();
#endif

		// check that the GUID is a version 1 GUID with the RFC 9562 variant
		if ((guidBytes[7] & 0xF0) != 0x10 || (guidBytes[8] & 0xC0) != 0x80)
			throw new ArgumentException("The GUID must be a version 1 GUID.", nameof(guid));

		// turn the bytes into a 60-bit timestamp; note that the bytes retrieved from the GUID are in LSB order
		var timestamp =
			((ulong) (guidBytes[7] & 0x0F)) << 56 |
			((ulong) guidBytes[6]) << 48 |
			((ulong) guidBytes[5]) << 40 |
			((ulong) guidBytes[4]) << 32 |
			((ulong) guidBytes[3]) << 24 |
			((ulong) guidBytes[2]) << 16 |
			((ulong) guidBytes[1]) << 8 |
			guidBytes[0];

		// rearrange into MSB order (with an LSB permutation that the Guid constructor will undo) and set the version to 6
		guidBytes[3] = (byte) (timestamp >> 52);
		guidBytes[2] = (byte) (timestamp >> 44);
		guidBytes[1] = (byte) (timestamp >> 36);
		guidBytes[0] = (byte) (timestamp >> 28);
		guidBytes[5] = (byte) (timestamp >> 20);
		guidBytes[4] = (byte) (timestamp >> 12);
		guidBytes[7] = (byte) (0x60 | ((timestamp >> 8) & 0x0F));
		guidBytes[6] = (byte) timestamp;

		return new Guid(guidBytes);
	}

	/// <summary>
	/// Creates a new Version 7 UUID based on the current time combined with random data.
	/// </summary>
	/// <returns>A new Version 7 UUID based on the current time and random data.</returns>
	/// <remarks>UUIDs are ordered by their millisecond timestamp. UUIDs created within the same millisecond, or after
	/// the system clock moves backwards, are not guaranteed to sort in the order they were created.</remarks>
	public static Guid CreateVersion7() =>
		CreateVersion7(DateTimeOffset.UtcNow, paramName: null);

#if NET8_0_OR_GREATER
	/// <summary>
	/// Creates a new Version 7 UUID based on the timestamp returned from <paramref name="timeProvider"/> combined with random data.
	/// </summary>
	/// <param name="timeProvider">A <see cref="TimeProvider"/> that can provide the current UTC time.</param>
	/// <returns>A new Version 7 UUID based on the specified time and random data.</returns>
	/// <remarks>UUIDs are ordered by their millisecond timestamp. UUIDs created within the same millisecond, or after
	/// <paramref name="timeProvider"/> returns an earlier time, are not guaranteed to sort in the order they were created.</remarks>
	public static Guid CreateVersion7(TimeProvider timeProvider)
	{
		ArgumentNullException.ThrowIfNull(timeProvider);
		return CreateVersion7(timeProvider.GetUtcNow(), nameof(timeProvider));
	}
#endif

	/// <summary>
	/// Creates a new Version 7 UUID from the specified timestamp.
	/// </summary>
	/// <param name="timestamp">The timestamp to be used to fill the <c>unix_ts_ms</c> field of the UUID.</param>
	/// <param name="paramName">The name of the public method's parameter that supplied <paramref name="timestamp"/>, if any.</param>
	/// <returns>A new time-based Version 7 UUID.</returns>
#if NET6_0_OR_GREATER
	[SkipLocalsInit]
#endif
	private static Guid CreateVersion7(DateTimeOffset timestamp, string? paramName)
	{
		var unixMilliseconds = timestamp.ToUnixTimeMilliseconds();
		if (unixMilliseconds < 0)
			throw new ArgumentOutOfRangeException(paramName, timestamp, "The timestamp must be after 1 January 1970.");

		// "UUIDv7 values are created by allocating a Unix timestamp in milliseconds in the most significant 48 bits ..."
		var timeHigh = (uint) (unixMilliseconds >> 16);
		var timeLow = (ushort) unixMilliseconds;

		// "... and filling the remaining 74 bits, excluding the required version and variant bits, with random bits"
#if NET6_0_OR_GREATER
		Span<byte> bytes = stackalloc byte[10];
		RandomNumberGenerator.Fill(bytes);
#else
		var bytes = new byte[10];
		s_rng.GetBytes(bytes);
#endif

		var randA = (ushort) (0x7000u | ((bytes[0] & 0xF) << 8) | bytes[1]);

		return new Guid(timeHigh, timeLow, randA,
			(byte) (bytes[2] & 0x3F | 0x80), bytes[3], bytes[4], bytes[5],
			bytes[6], bytes[7], bytes[8], bytes[9]);
	}

	/// <summary>
	/// Creates a new <a href="https://github.com/jetify-com/typeid">TypeID</a> with an optional type prefix using a
	/// Version 7 UUID based on the current time and random data.
	/// </summary>
	/// <param name="prefix">The TypeID type prefix. May be empty; otherwise it must contain at most 63 lowercase ASCII
	/// letters or underscores and start and end with a letter.</param>
	/// <returns>A new TypeID string.</returns>
	/// <exception cref="ArgumentException"><paramref name="prefix"/> is not a valid TypeID prefix.</exception>
	public static string CreateTypeId(string prefix = "") =>
		ToTypeIdString(CreateVersion7(), prefix);

	/// <summary>
	/// Formats the specified <see cref="Guid"/> as a <a href="https://github.com/jetify-com/typeid">TypeID</a>.
	/// </summary>
	/// <param name="guid">The 128-bit UUID to encode.</param>
	/// <param name="prefix">The TypeID type prefix. May be empty; otherwise it must contain at most 63 lowercase ASCII
	/// letters or underscores and start and end with a letter.</param>
	/// <returns>The TypeID string for the specified UUID and prefix.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="prefix"/> is <see langword="null"/>.</exception>
	/// <exception cref="ArgumentException"><paramref name="prefix"/> is not a valid TypeID prefix.</exception>
	/// <remarks>Any UUID version can be encoded; use <see cref="CreateTypeId"/> to generate a new UUIDv7 TypeID.</remarks>
	public static string ToTypeIdString(Guid guid, string prefix = "")
	{
#if NET6_0_OR_GREATER
		ArgumentNullException.ThrowIfNull(prefix);
#else
		if (prefix is null)
			throw new ArgumentNullException(nameof(prefix));
#endif
		ValidateTypeIdPrefix(prefix.AsSpan());

		var length = prefix.Length == 0 ? 26 : prefix.Length + 27;
#if NET6_0_OR_GREATER
		return string.Create(length, (guid, prefix), static (destination, state) =>
			FormatTypeId(state.guid, state.prefix.AsSpan(), destination));
#else
		var destination = new char[length];
		FormatTypeId(guid, prefix.AsSpan(), destination);
		return new string(destination);
#endif
	}

	/// <summary>
	/// Tries to format the specified <see cref="Guid"/> as a <a href="https://github.com/jetify-com/typeid">TypeID</a>
	/// into the provided character span.
	/// </summary>
	/// <param name="guid">The 128-bit UUID to encode.</param>
	/// <param name="prefix">The TypeID type prefix. May be empty; otherwise it must contain at most 63 lowercase ASCII
	/// letters or underscores and start and end with a letter.</param>
	/// <param name="destination">The span in which to write the TypeID. It must have room for the prefix, a separator
	/// (when the prefix is non-empty), and a 26-character suffix.</param>
	/// <param name="charsWritten">When this method returns, contains the number of characters written into
	/// <paramref name="destination"/>.</param>
	/// <returns><see langword="true"/> if the TypeID was written; otherwise, <see langword="false"/>.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="prefix"/> is <see langword="null"/>.</exception>
	/// <exception cref="ArgumentException"><paramref name="prefix"/> is not a valid TypeID prefix.</exception>
	public static bool TryFormatTypeId(Guid guid, string prefix, Span<char> destination, out int charsWritten)
	{
#if NET6_0_OR_GREATER
		ArgumentNullException.ThrowIfNull(prefix);
#else
		if (prefix is null)
			throw new ArgumentNullException(nameof(prefix));
#endif
		ValidateTypeIdPrefix(prefix.AsSpan());

		var requiredLength = prefix.Length == 0 ? 26 : prefix.Length + 27;
		if (destination.Length < requiredLength)
		{
			charsWritten = 0;
			return false;
		}

		FormatTypeId(guid, prefix.AsSpan(), destination);
		charsWritten = requiredLength;
		return true;
	}

	/// <summary>
	/// Tries to format the specified <see cref="Guid"/> as a <a href="https://github.com/jetify-com/typeid">TypeID</a>
	/// into the provided byte span as UTF-8.
	/// </summary>
	/// <param name="guid">The 128-bit UUID to encode.</param>
	/// <param name="prefix">The TypeID type prefix. May be empty; otherwise it must contain at most 63 lowercase ASCII
	/// letters or underscores and start and end with a letter.</param>
	/// <param name="destination">The span in which to write the TypeID. It must have room for the prefix, a separator
	/// (when the prefix is non-empty), and a 26-character suffix.</param>
	/// <param name="bytesWritten">When this method returns, contains the number of bytes written into
	/// <paramref name="destination"/>.</param>
	/// <returns><see langword="true"/> if the TypeID was written; otherwise, <see langword="false"/>.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="prefix"/> is <see langword="null"/>.</exception>
	/// <exception cref="ArgumentException"><paramref name="prefix"/> is not a valid TypeID prefix.</exception>
	public static bool TryFormatTypeId(Guid guid, string prefix, Span<byte> destination, out int bytesWritten)
	{
#if NET6_0_OR_GREATER
		ArgumentNullException.ThrowIfNull(prefix);
#else
		if (prefix is null)
			throw new ArgumentNullException(nameof(prefix));
#endif
		ValidateTypeIdPrefix(prefix.AsSpan());

		var requiredLength = prefix.Length == 0 ? 26 : prefix.Length + 27;
		if (destination.Length < requiredLength)
		{
			bytesWritten = 0;
			return false;
		}

		Span<char> chars = stackalloc char[90];
		FormatTypeId(guid, prefix.AsSpan(), chars);
		for (var i = 0; i < requiredLength; i++)
			destination[i] = (byte) chars[i];
		bytesWritten = requiredLength;
		return true;
	}

	private static void FormatTypeId(Guid guid, ReadOnlySpan<char> prefix, Span<char> destination)
	{
		prefix.CopyTo(destination);
		var offset = prefix.Length;
		if (offset > 0)
			destination[offset++] = '_';

#if NET6_0_OR_GREATER
		Span<byte> guidBytes = stackalloc byte[16];
#else
		var guidBytes = new byte[16];
#endif
		WriteBigEndian(guid, guidBytes);
		FormatTypeIdSuffix(guidBytes, destination.Slice(offset));
	}

	private static void FormatTypeIdSuffix(ReadOnlySpan<byte> guidBytes, Span<char> destination)
	{
		uint buffer = 0;
		var bits = 2;
		var outputIndex = 0;
		for (var i = 0; i < guidBytes.Length; i++)
		{
			buffer = (buffer << 8) | guidBytes[i];
			bits += 8;
			while (bits >= 5)
			{
				bits -= 5;
				destination[outputIndex++] = TypeIdAlphabet[(int) ((buffer >> bits) & 0x1F)];
			}
			buffer &= (1u << bits) - 1;
		}
	}

	private static void ValidateTypeIdPrefix(ReadOnlySpan<char> prefix)
	{
		if (prefix.Length > 63)
			throw new ArgumentException("The TypeID prefix must be at most 63 characters.", nameof(prefix));
		if (prefix.Length == 0)
			return;
		if (!IsLowercaseAsciiLetter(prefix[0]) || !IsLowercaseAsciiLetter(prefix[prefix.Length - 1]))
			throw new ArgumentException("The TypeID prefix must start and end with a lowercase ASCII letter.", nameof(prefix));
		for (var i = 0; i < prefix.Length; i++)
		{
			if (!IsLowercaseAsciiLetter(prefix[i]) && prefix[i] != '_')
				throw new ArgumentException("The TypeID prefix may contain only lowercase ASCII letters and underscores.", nameof(prefix));
		}
	}

	private static bool IsLowercaseAsciiLetter(char c) => c is >= 'a' and <= 'z';

	/// <summary>
	/// Creates a Version 8 UUID from the first 16 bytes of the specified input. Those bytes are copied to the returned
	/// <see cref="Guid"/> except for the reserved <c>version</c> and <c>variant</c> bits, which are set to 8
	/// and 2 respectively; any additional bytes are ignored.
	/// </summary>
	/// <param name="bytes">The bytes to use to initialize the UUID.</param>
	/// <returns>A new Version 8 UUID.</returns>
	/// <remarks>This method treats the bytes in big-endian (network) order; the first byte in <paramref name="bytes"/>
	/// will be the first byte in the standard string representation of the returned <see cref="Guid"/>.
	/// This differs from the <see cref="Guid(byte[])"/> constructor, which treats the first three fields as little-endian,
	/// so <see cref="Guid.ToByteArray()"/> returns each of the first three groups of bytes (4, 2, and 2 bytes) in reverse
	/// order compared to <paramref name="bytes"/>; the last 8 bytes are unchanged.
	/// </remarks>
	public static Guid CreateVersion8(byte[] bytes)
	{
#if NET6_0_OR_GREATER
		ArgumentNullException.ThrowIfNull(bytes);
#else
		if (bytes is null)
			throw new ArgumentNullException(nameof(bytes));
#endif
		return CreateVersion8(bytes.AsSpan());
	}

	/// <summary>
	/// Creates a Version 8 UUID from the first 16 bytes of the specified input. Those bytes are copied to the returned
	/// <see cref="Guid"/> except for the reserved <c>version</c> and <c>variant</c> bits, which are set to 8
	/// and 2 respectively; any additional bytes are ignored.
	/// </summary>
	/// <param name="bytes">The bytes to use to initialize the UUID.</param>
	/// <returns>A new Version 8 UUID.</returns>
	/// <remarks>This method treats the bytes in big-endian (network) order; the first byte in <paramref name="bytes"/>
	/// will be the first byte in the standard string representation of the returned <see cref="Guid"/>.
	/// This differs from the <see cref="Guid(byte[])"/> constructor, which treats the first three fields as little-endian,
	/// so <see cref="Guid.ToByteArray()"/> returns each of the first three groups of bytes (4, 2, and 2 bytes) in reverse
	/// order compared to <paramref name="bytes"/>; the last 8 bytes are unchanged.
	/// </remarks>
	public static Guid CreateVersion8(ReadOnlySpan<byte> bytes)
	{
		if (bytes.Length < 16)
			throw new ArgumentException("At least sixteen bytes must be provided", nameof(bytes));

		return CreateGuid(bytes, 8);
	}

	/// <summary>
	/// Creates a Version 8 UUID from a name in the specified namespace using the specified hash algorithm, according to the algorithm
	/// in <a href="https://www.rfc-editor.org/rfc/rfc9562#name-name-based-uuid-generation">RFC 9562, section 6.5</a>.
	/// </summary>
	/// <param name="hashAlgorithmName">The name of the hash algorithm to use. Supported values are <c>SHA256</c>, <c>SHA384</c>, and <c>SHA512</c>;
	/// on .NET 8 and later, <c>SHA3-256</c>, <c>SHA3-384</c>, and <c>SHA3-512</c> are also supported if the platform supports SHA-3.</param>
	/// <param name="namespaceId">The namespace ID.</param>
	/// <param name="name">The name within that namespace ID.</param>
	/// <returns>A version 8 UUID formed by hashing the namespace ID and name.</returns>
	public static Guid CreateVersion8FromName(HashAlgorithmName hashAlgorithmName, Guid namespaceId, byte[] name)
	{
#if NET6_0_OR_GREATER
		ArgumentNullException.ThrowIfNull(name);
		return CreateVersion8FromName(hashAlgorithmName, namespaceId, name.AsSpan());
#else
		if (name is null)
			throw new ArgumentNullException(nameof(name));
		using var algorithm = GetHashAlgorithm(hashAlgorithmName);

		// add the namespace bytes (in network order) to the hash
		var namespaceBytes = new byte[16];
		WriteBigEndian(namespaceId, namespaceBytes);
		algorithm.TransformBlock(namespaceBytes, 0, namespaceBytes.Length, null, 0);

		// add the name to the hash (TransformFinalBlock would return an unneeded copy of the name)
		algorithm.TransformBlock(name, 0, name.Length, null, 0);
		algorithm.TransformFinalBlock(Array.Empty<byte>(), 0, 0);

		// the initial bytes from the hash are copied straight to the bytes of the new GUID, with the version and variant bits set
		return CreateGuid(algorithm.Hash, 8);
#endif
	}

	/// <summary>
	/// Creates a Version 8 UUID from a name in the specified namespace using the specified hash algorithm, according to the algorithm
	/// in <a href="https://www.rfc-editor.org/rfc/rfc9562#name-name-based-uuid-generation">RFC 9562, section 6.5</a>.
	/// </summary>
	/// <param name="hashAlgorithmName">The name of the hash algorithm to use. Supported values are <c>SHA256</c>, <c>SHA384</c>, and <c>SHA512</c>;
	/// on .NET 8 and later, <c>SHA3-256</c>, <c>SHA3-384</c>, and <c>SHA3-512</c> are also supported if the platform supports SHA-3.</param>
	/// <param name="namespaceId">The namespace ID.</param>
	/// <param name="name">The name within that namespace ID.</param>
	/// <returns>A version 8 UUID formed by hashing the namespace ID and name.</returns>
#if NET6_0_OR_GREATER
	[SkipLocalsInit]
#endif
	public static Guid CreateVersion8FromName(HashAlgorithmName hashAlgorithmName, Guid namespaceId, ReadOnlySpan<byte> name)
	{
#if NET6_0_OR_GREATER
		HashData hashData = hashAlgorithmName.Name switch
		{
			"SHA256" => SHA256.HashData,
			"SHA384" => SHA384.HashData,
			"SHA512" => SHA512.HashData,
#if NET8_0_OR_GREATER
			"SHA3-256" => SHA3_256.HashData,
			"SHA3-384" => SHA3_384.HashData,
			"SHA3-512" => SHA3_512.HashData,
#endif
			_ => throw new ArgumentException($"Unsupported hash algorithm name: {hashAlgorithmName.Name}", nameof(hashAlgorithmName)),
		};

		// compute the hash of [ namespace ID (in network order), name ]
		Span<byte> buffer = name.Length < 500 ? stackalloc byte[16 + name.Length] : new byte[16 + name.Length];
		WriteBigEndian(namespaceId, buffer);
		name.CopyTo(buffer[16..]);
		Span<byte> hashOutput = stackalloc byte[64];
		hashData(buffer, hashOutput);

		// the initial bytes from the hash are copied straight to the bytes of the new GUID, with the version and variant bits set
		return CreateGuid(hashOutput, 8);
#else
		return CreateVersion8FromName(hashAlgorithmName, namespaceId, name.ToArray());
#endif
	}

#if NET6_0_OR_GREATER
	private delegate int HashData(ReadOnlySpan<byte> source, Span<byte> destination);
#else
	private static HashAlgorithm GetHashAlgorithm(HashAlgorithmName hashAlgorithmName) =>
		hashAlgorithmName.Name switch
		{
			"SHA256" => SHA256.Create(),
			"SHA384" => SHA384.Create(),
			"SHA512" => SHA512.Create(),
			_ => throw new ArgumentException($"Unsupported hash algorithm name: {hashAlgorithmName.Name}", nameof(hashAlgorithmName)),
		};
#endif

	/// <summary>
	/// The namespace for fully-qualified domain names (from RFC 9562, Section 6.6).
	/// </summary>
	public static readonly Guid DnsNamespace = new("6ba7b810-9dad-11d1-80b4-00c04fd430c8");

	/// <summary>
	/// The namespace for URLs (from RFC 9562, Section 6.6).
	/// </summary>
	public static readonly Guid UrlNamespace = new("6ba7b811-9dad-11d1-80b4-00c04fd430c8");

	/// <summary>
	/// The namespace for ISO OIDs (from RFC 9562, Section 6.6).
	/// </summary>
	public static readonly Guid IsoOidNamespace = new("6ba7b812-9dad-11d1-80b4-00c04fd430c8");

	/// <summary>
	/// The namespace for X.500 distinguished names (from RFC 9562, Section 6.6).
	/// </summary>
	public static readonly Guid X500Namespace = new("6ba7b814-9dad-11d1-80b4-00c04fd430c8");

	private static void ValidateVersion(int version)
	{
		if (version is not (3 or 5))
			throw new ArgumentOutOfRangeException(nameof(version), version, "version must be either 3 or 5.");
	}

	// Creates a GUID from the first 16 bytes of 'bytes' (in network order, i.e., MSB-first), setting the version and variant bits.
	private static Guid CreateGuid(ReadOnlySpan<byte> bytes, int version) =>
		new(BinaryPrimitives.ReadUInt32BigEndian(bytes),
			BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(4)),
			(ushort) ((BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(6)) & 0x0FFF) | (version << 12)),
			(byte) ((bytes[8] & 0x3F) | 0x80), bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);

	// Writes the 16 bytes of 'guid' to the start of 'destination' in network order (MSB-first).
	private static void WriteBigEndian(Guid guid, Span<byte> destination)
	{
#if NET8_0_OR_GREATER
		guid.TryWriteBytes(destination, bigEndian: true, out _);
#else
#if NET6_0_OR_GREATER
		guid.TryWriteBytes(destination);
#else
		guid.ToByteArray().AsSpan().CopyTo(destination);
#endif

		// the first three fields are stored in little-endian order
		destination.Slice(0, 4).Reverse();
		destination.Slice(4, 2).Reverse();
		destination.Slice(6, 2).Reverse();
#endif
	}

	// UUID v1 and v6 uses a count of 100-nanosecond intervals since 00:00:00.00 UTC, 15 October 1582
	private static readonly DateTime s_gregorianEpoch = new(1582, 10, 15, 0, 0, 0, DateTimeKind.Utc);

	private const string TypeIdAlphabet = "0123456789abcdefghjkmnpqrstvwxyz";

	// throws EncoderFallbackException for invalid UTF-16 instead of substituting U+FFFD
	private static readonly UTF8Encoding s_strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

#if !NET6_0_OR_GREATER
	// thread-safe; creating a new instance for every UUID is slow on .NET Framework
	private static readonly RandomNumberGenerator s_rng = RandomNumberGenerator.Create();
#endif
}
