using System.Security.Cryptography;
using System.Text;

namespace Ares.Web.Services;

/// <summary>
/// Shared canonical HMAC-SHA256 signer matching backend `ares.security.signing.HmacVerifier`.
/// </summary>
internal static class AresHmacSigner
{
    public static (string Timestamp, string Nonce, string Signature, string KeyId) ComputeHeaders(
        HttpMethod method,
        Uri? requestUri,
        Uri? baseAddress,
        string signingKey,
        string keyId = "ares-web",
        string body = "")
    {
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var nonce = Guid.NewGuid().ToString("N");
        if (string.IsNullOrEmpty(signingKey))
        {
            return (timestamp, nonce, string.Empty, keyId);
        }

        Uri? resolvedUri = requestUri;
        if (resolvedUri is not null && !resolvedUri.IsAbsoluteUri && baseAddress is not null)
        {
            resolvedUri = new Uri(baseAddress, resolvedUri);
        }

        // Starlette/uvicorn signs percent-decoded ASGI scope["path"]
        var path = Uri.UnescapeDataString(resolvedUri?.AbsolutePath ?? string.Empty);
        var query = resolvedUri?.Query.TrimStart('?') ?? string.Empty;
        var canonical = string.Join("\n", method.Method.ToUpperInvariant(), path, query, ComputeSha256(body), timestamp, nonce);
        var signature = ComputeHmacSha256(canonical, signingKey);
        return (timestamp, nonce, signature, keyId);
    }

    public static void AttachHeaders(
        HttpRequestMessage request,
        Uri? baseAddress,
        string? signingKey,
        string keyId = "ares-web",
        string body = "")
    {
        if (string.IsNullOrEmpty(signingKey))
        {
            return;
        }

        var (timestamp, nonce, signature, resolvedKeyId) = ComputeHeaders(
            request.Method,
            request.RequestUri,
            baseAddress,
            signingKey,
            keyId,
            body);

        if (!string.IsNullOrEmpty(signature))
        {
            request.Headers.Remove("X-Ares-Timestamp");
            request.Headers.Remove("X-Ares-Nonce");
            request.Headers.Remove("X-Ares-Signature");
            request.Headers.Remove("X-Ares-Key-Id");
            request.Headers.TryAddWithoutValidation("X-Ares-Timestamp", timestamp);
            request.Headers.TryAddWithoutValidation("X-Ares-Nonce", nonce);
            request.Headers.TryAddWithoutValidation("X-Ares-Signature", signature);
            request.Headers.TryAddWithoutValidation("X-Ares-Key-Id", resolvedKeyId);
        }
    }

    public static string ComputeSha256(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string ComputeHmacSha256(string message, string key)
    {
        var hash = HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes(message));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
