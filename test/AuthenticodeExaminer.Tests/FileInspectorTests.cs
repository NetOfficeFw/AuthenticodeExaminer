using System.IO;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace AuthenticodeExaminer.Tests
{
    public static class FileInspectorTests
    {
        [Fact]
        public static void ShouldValidateFileSuccessfully()
        {
            var inspector = new FileInspector(Path.Combine("inputs", "AuthenticodeExaminer-good.dl_"));
            var result = inspector.Validate(RevocationChecking.None);
            Assert.Equal(SignatureCheckResult.Valid, result);
        }

        [Fact]
        public static void ShouldCorrectlyReportUnsignedFile()
        {
            // Use the current DLL since it will never be signed.
            var inspector = new FileInspector(typeof(FileInspectorTests).Assembly.Location);
            var result = inspector.Validate(RevocationChecking.None);
            Assert.Equal(SignatureCheckResult.NoSignature, result);
        }

        [Fact]
        public static void ShouldCorrectlyReportBadFileSignature()
        {
            var inspector = new FileInspector(Path.Combine("inputs", "AuthenticodeExaminer-bad.dl_"));
            var result = inspector.Validate(RevocationChecking.None);
            Assert.Equal(SignatureCheckResult.BadDigest, result);
        }

        [Fact]
        public static void ShouldCorrectlyReportUnknownFileTypeForSubject()
        {
            var inspector = new FileInspector(Path.Combine("inputs", "wat.txt"));
            var result = inspector.Validate(RevocationChecking.None);
            Assert.Equal(SignatureCheckResult.UnknownSubject, result);
        }

        [Fact]
        public static void ShouldExtractSignatures()
        {
            var inspector = new FileInspector(Path.Combine("inputs", "AuthenticodeExaminer-good.dl_"));
            var signatures = inspector.GetSignatures();
            Assert.NotEmpty(signatures);
        }

        [Fact]
        public static void ShouldExtractSignaturesEvenForBadDigest()
        {
            var inspector = new FileInspector(Path.Combine("inputs", "AuthenticodeExaminer-bad.dl_"));
            var signatures = inspector.GetSignatures();
            Assert.NotEmpty(signatures);
        }

        [Theory]
        [InlineData("CefSharp.dl_", "CN=sli.do s.r.o., O=sli.do s.r.o., STREET=Vajnorska 100/A, L=Bratislava, S=Bratislava, C=SK")]
        [InlineData("NetOffice_v1.9.8.dl_", "CN=Jozef Izso, O=Jozef Izso, L=Bratislava, S=Bratislava, C=SK")]
        public static void ShouldExtractSigningCertificateForAzureArtifactSignedFiles(string fileName, string expectedSubject)
        {
            var inspector = new FileInspector(Path.Combine("inputs", fileName));
            var signature = Assert.Single(inspector.GetSignatures());

            var certificate = Assert.IsType<X509Certificate2>(signature.SigningCertificate);
            Assert.Equal(expectedSubject, certificate.Subject);
        }
    }
}
