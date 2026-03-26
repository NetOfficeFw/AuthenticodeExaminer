# Bug Report: SigningCertificate is null for `dotnet sign` / Azure Artifacts signed PE files

## Summary

`AuthenticodeExaminer` failed to populate `AuthenticodeSignature.SigningCertificate` for `test/AuthenticodeExaminer.Tests/inputs/CefSharp.dll`.

This file was signed with the `dotnet sign` tool using the Azure Artifacts Signing service. The existing implementation handled signatures produced by more traditional tooling such as `signtool.exe`, but did not correctly resolve the signer certificate for this newer signing format.

## Impact

- `FileInspector.GetSignatures()` returned a signature object for the file, but `SigningCertificate` was `null`.
- Consumers could not read the signer identity even though the file was validly Authenticode-signed.
- Any logic depending on signer subject, issuer, thumbprint, or certificate chain construction from `SigningCertificate` behaved incorrectly for this class of signed binaries.

## Expected Behavior

For signed PE files, `AuthenticodeSignature.SigningCertificate` should return the end-entity certificate that produced the signature, regardless of whether the file was signed by `signtool.exe` or by `dotnet sign` with Azure Artifacts Signing.

For `CefSharp.dll`, the expected signer certificate subject is:

`CN=sli.do s.r.o., O=sli.do s.r.o., STREET=Vajnorska 100/A, L=Bratislava, S=Bratislava, C=SK`

## Actual Behavior

The signature was extracted, but the signing certificate could not be resolved by the library's original certificate lookup logic.

## Root Cause

The implementation in `CmsSignature` relied on resolving the signer certificate from native signer metadata using:

- issuer + serial number, or
- subject key identifier encoded in the signer info

That assumption was too narrow for the CMS emitted by `dotnet sign` / Azure Artifacts Signing. In this case, the signer certificate was present and recoverable from the CMS payload, but the native lookup path did not match it, so `Certificate` remained `null`.

## Fix

The implementation was updated to:

1. Preserve the signer index for root signatures.
2. Attempt the existing native certificate resolution first.
3. Fall back to decoding the full CMS with `SignedCms` when native resolution fails.
4. Use the matching `SignerInfo.Certificate` from the decoded CMS.
5. Merge any certificates exposed by `SignedCms` into `AdditionalCertificates`.

This preserves the previous behavior for existing signatures while correctly handling the `dotnet sign` / Azure Artifacts format.

## Test Coverage

An integration test was added for `test/AuthenticodeExaminer.Tests/inputs/CefSharp.dll` asserting that:

- exactly one signature is extracted
- `SigningCertificate` is not null
- the certificate subject matches the expected signer

## Verification

`dotnet test test\AuthenticodeExaminer.Tests\AuthenticodeExaminer.Tests.csproj`

Result:

- `net8.0`: passed
- `net472`: passed
