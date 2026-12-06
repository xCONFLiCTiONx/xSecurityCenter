using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace xScanner.Analysis
{
    public sealed class AuthenticodeVerificationResult
    {
        public bool IsValid { get; set; }
        public bool IsCatalogSigned { get; set; }
        public bool IsTrustedMicrosoft { get; set; }
        public string SignerName { get; set; } = string.Empty;
        public string IssuerName { get; set; } = string.Empty;
        public uint TrustStatusCode { get; set; }
    }

    /// <summary>
    /// Cryptographically verifies Windows Authenticode signatures (both embedded and Windows catalog-signed)
    /// via native WinVerifyTrust (wintrust.dll), so tampered or unsigned files can never spoof a signature
    /// while legitimate signed OS/Microsoft binaries are accurately recognized.
    /// </summary>
    public static class AuthenticodeVerifier
    {
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_CHOICE_CATALOG = 2;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
        private const uint WTD_REVOCATION_CHECK_NONE = 0x00000010;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public string pcwszCatalogFilePath;
            public string pcwszMemberTag;
            public string pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pUnionInfo;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public string? pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

        public static AuthenticodeVerificationResult Verify(string filePath)
        {
            var result = new AuthenticodeVerificationResult();
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return result;

            try
            {
                // 1. Check embedded Authenticode signature via WinVerifyTrust
                uint embeddedStatus = VerifyEmbeddedSignature(filePath);
                result.TrustStatusCode = embeddedStatus;

                if (embeddedStatus == 0)
                {
                    result.IsValid = true;
                    PopulateCertificateMetadata(filePath, result);
                    return result;
                }

                // 2. Fallback: check Windows system catalog signature (WinSxS / System32 / drivers)
                if (TryVerifyCatalogSignature(filePath, out string catalogPath, out uint catalogStatus))
                {
                    result.IsValid = true;
                    result.IsCatalogSigned = true;
                    result.TrustStatusCode = catalogStatus;
                    PopulateCertificateMetadata(catalogPath, result);
                    return result;
                }
            }
            catch
            {
                // Treat verification errors conservatively as unverified
            }

            return result;
        }

        private static uint VerifyEmbeddedSignature(string filePath)
        {
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            IntPtr fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pUnionInfo = fileInfoPtr,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
                };

                uint status = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

                data.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

                return status;
            }
            finally
            {
                Marshal.FreeCoTaskMem(fileInfoPtr);
            }
        }

        private static bool TryVerifyCatalogSignature(string filePath, out string catalogPath, out uint status)
        {
            catalogPath = string.Empty;
            status = 0x800B0100; // TRUST_E_NOSIGNATURE

            IntPtr hCatAdmin = IntPtr.Zero;
            IntPtr hCatInfo = IntPtr.Zero;

            try
            {
                if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                    return false;

                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();

                uint hashLen = 0;
                CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
                if (hashLen == 0 || hashLen > 128)
                    return false;

                byte[] hashBytes = new byte[hashLen];
                if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hashBytes, 0))
                    return false;

                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashLen, 0, IntPtr.Zero);
                if (hCatInfo == IntPtr.Zero)
                    return false;

                var catInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) || string.IsNullOrEmpty(catInfo.wszCatalogFile))
                    return false;

                string memberTag = Convert.ToHexString(hashBytes);
                IntPtr hashPtr = Marshal.AllocCoTaskMem(hashBytes.Length);
                IntPtr catUnionPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                try
                {
                    Marshal.Copy(hashBytes, 0, hashPtr, hashBytes.Length);
                    var wtCat = new WINTRUST_CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                        dwCatalogVersion = 0,
                        pcwszCatalogFilePath = catInfo.wszCatalogFile,
                        pcwszMemberTag = memberTag,
                        pcwszMemberFilePath = filePath,
                        hMemberFile = hFile,
                        pbCalculatedFileHash = hashPtr,
                        cbCalculatedFileHash = hashLen,
                        pcCatalogContext = IntPtr.Zero,
                        hCatAdmin = hCatAdmin
                    };
                    Marshal.StructureToPtr(wtCat, catUnionPtr, false);

                    var data = new WINTRUST_DATA
                    {
                        cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                        dwUIChoice = WTD_UI_NONE,
                        fdwRevocationChecks = WTD_REVOKE_NONE,
                        dwUnionChoice = WTD_CHOICE_CATALOG,
                        pUnionInfo = catUnionPtr,
                        dwStateAction = WTD_STATEACTION_VERIFY,
                        dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
                    };

                    status = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

                    if (status == 0)
                    {
                        catalogPath = catInfo.wszCatalogFile;
                        return true;
                    }
                }
                finally
                {
                    Marshal.FreeCoTaskMem(catUnionPtr);
                    Marshal.FreeCoTaskMem(hashPtr);
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero)
                    CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                if (hCatAdmin != IntPtr.Zero)
                    CryptCATAdminReleaseContext(hCatAdmin, 0);
            }

            return false;
        }

        private static void PopulateCertificateMetadata(string signedFileOrCatalog, AuthenticodeVerificationResult result)
        {
            try
            {
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFileOrCatalog));
                result.SignerName = cert.Subject ?? string.Empty;
                result.IssuerName = cert.Issuer ?? string.Empty;

                // Only mark TrustedMicrosoft when BOTH WinVerifyTrust succeeded AND the signer/issuer are Microsoft.
                bool signerIsMicrosoft =
                    result.SignerName.Contains("CN=Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
                    result.SignerName.Contains("CN=Microsoft Windows", StringComparison.OrdinalIgnoreCase);

                bool issuerIsMicrosoft =
                    result.IssuerName.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);

                result.IsTrustedMicrosoft = result.IsValid && signerIsMicrosoft && issuerIsMicrosoft;
            }
            catch
            {
                // Keep IsValid = true from WinVerifyTrust even if metadata parsing fails
            }
        }
    }
}
