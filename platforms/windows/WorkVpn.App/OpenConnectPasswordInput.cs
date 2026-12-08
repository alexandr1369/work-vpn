using System.Security.Cryptography;
using System.Text;

namespace WorkVpn;

internal static class OpenConnectPasswordInput
{
    // The bundled Windows engine decodes redirected stdin through its C runtime locale.
    // Its runtime accepts Windows code pages, including 1251 and 1252, but not a forced UTF-8 locale.
    internal static Encoding? SelectEncoding(string password, int windowsCodePage)
    {
        foreach (int codePage in new[] { windowsCodePage, 1251, 1252 }.Distinct())
        {
            if (codePage is 0 or 65001) continue;
            var encoding = CodePagesEncodingProvider.Instance.GetEncoding(
                codePage, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
            if (encoding == null) continue;

            try
            {
                var bytes = encoding.GetBytes(password);
                try
                {
                    if (encoding.GetString(bytes) == password) return encoding;
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            catch (ArgumentException error) when (error is EncoderFallbackException or DecoderFallbackException) { }
        }

        return null;
    }
}
