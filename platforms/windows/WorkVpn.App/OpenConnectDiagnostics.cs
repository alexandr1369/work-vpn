namespace WorkVpn;

internal static class OpenConnectDiagnostics
{
    private const string CertificateFailure = "Server certificate verify failed: ";
    private const string UnexpectedHttp = "Unexpected ";

    // Forward only fixed categories and numeric HTTP statuses from OpenConnect 9.21.
    // Engine output can contain gateway names, usernames, URLs, and cookies.
    internal static string? Classify(string line)
    {
        bool StartsWith(string prefix) => line.StartsWith(prefix, StringComparison.Ordinal);

        if (StartsWith(CertificateFailure))
        {
            return line[CertificateFailure.Length..] switch
            {
                "signer not found" or "signer not a CA certificate" => "OpenConnect certificate: issuer is not trusted.",
                "certificate expired" or "certificate not yet activated" => "OpenConnect certificate: outside validity period.",
                "certificate does not match hostname" or "certificate does not match SNI" => "OpenConnect certificate: gateway name mismatch.",
                "certificate revoked" => "OpenConnect certificate: revoked.",
                _ => "OpenConnect certificate: verification reported an error."
            };
        }

        if (line.Contains("HTTP/1.1 401", StringComparison.Ordinal) || line.Contains("HTTP 401", StringComparison.Ordinal))
            return "VPN authentication rejected (401)";
        if (StartsWith(UnexpectedHttp) && line.EndsWith(" result from server", StringComparison.Ordinal) &&
            line.Length == UnexpectedHttp.Length + 3 + " result from server".Length &&
            int.TryParse(line.AsSpan(UnexpectedHttp.Length, 3), out int status) && status is >= 300 and <= 599)
            return $"OpenConnect HTTP: gateway returned {status}.";
        if (StartsWith("Connected to HTTPS on "))
            return "OpenConnect TLS: connection established.";
        if (StartsWith("Failed to connect to "))
            return "OpenConnect TCP: could not reach the gateway.";
        if (StartsWith("SSL connection failure") || line is "Server presented no certificate")
            return "OpenConnect TLS: handshake failed.";
        if (StartsWith("Error reading HTTP response") || StartsWith("Failed to parse HTTP response") ||
            line is "Error fetching HTTPS response" or "Failed to parse server response")
            return "OpenConnect HTTP: could not read the gateway response.";
        if (StartsWith("fgetws (stdin)"))
            return "OpenConnect authentication: could not read password input.";
        if (line.EndsWith("***", StringComparison.Ordinal))
        {
            // OpenConnect appends this marker to a prompt it could not answer.
            // Report known field types without copying labels or offered choices.
            var prompt = line.AsSpan(0, line.Length - 3).Trim();
            if (prompt.Equals("Password:", StringComparison.OrdinalIgnoreCase))
                return "OpenConnect authentication: prompted for a password.";
            if (prompt.Equals("Passcode:", StringComparison.OrdinalIgnoreCase) ||
                prompt.Equals("OTP:", StringComparison.OrdinalIgnoreCase))
                return "OpenConnect authentication: prompted for a passcode.";
            if (prompt.Equals("Username:", StringComparison.OrdinalIgnoreCase))
                return "OpenConnect authentication: prompted for a username.";
            if (prompt.EndsWith("]:", StringComparison.Ordinal) && prompt.Contains('['))
                return "OpenConnect authentication: prompted to choose an option.";
        }
        if (line == "User input required in non-interactive mode")
            return "OpenConnect authentication: server requires input the service cannot supply.";
        if (line == "Failed to complete authentication")
            return "OpenConnect authentication: did not complete.";
        if (StartsWith("VPN service unavailable") || line is "Creating SSL connection failed" or "Cookie was rejected by server; exiting." or "Session terminated by server; exiting.")
            return "OpenConnect tunnel: gateway session setup or continuation failed.";
        if (StartsWith("Could not open Wintun adapter") || StartsWith("Could not create Wintun adapter") || StartsWith("Failed to create Wintun session"))
            return "OpenConnect tunnel: Wintun adapter or session setup failed.";

        return null;
    }
}
