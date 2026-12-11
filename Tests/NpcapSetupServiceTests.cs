using System.IO;
using ATSisNetworkScanningSystem.Core.Services;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class NpcapSetupServiceTests
{
    [Fact]
    public void ParseOfficialInstallerUrlFromHtml_HandlesRelativeAndAbsoluteDistLinks()
    {
        string htmlRel = """<a href="dist/npcap-1.80.exe">Npcap 1.80 installer</a>""";
        Assert.Equal("https://npcap.com/dist/npcap-1.80.exe", NpcapSetupService.ParseOfficialInstallerUrlFromHtml(htmlRel));

        string htmlAbs = """<a href="https://npcap.com/dist/npcap-1.81.exe">Download</a>""";
        Assert.Equal("https://npcap.com/dist/npcap-1.81.exe", NpcapSetupService.ParseOfficialInstallerUrlFromHtml(htmlAbs));

        Assert.Null(NpcapSetupService.ParseOfficialInstallerUrlFromHtml("<html>no installer link</html>"));
    }

    [Fact]
    public void FindLocalBundledInstaller_FindsNewestNpcapExeInDriversFolder()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"atsis_npcap_test_{Guid.NewGuid():N}");
        string driversDir = Path.Combine(tempRoot, "Drivers");
        Directory.CreateDirectory(driversDir);

        try
        {
            // Geçerli boyutta (>100KB) iki yerel kurulum dosyası oluştur
            byte[] dummyPe = new byte[120_000];
            dummyPe[0] = (byte)'M';
            dummyPe[1] = (byte)'Z';

            string oldVer = Path.Combine(driversDir, "npcap-1.79.exe");
            string newVer = Path.Combine(driversDir, "npcap-1.81.exe");
            File.WriteAllBytes(oldVer, dummyPe);
            File.WriteAllBytes(newVer, dummyPe);

            string? found = NpcapSetupService.FindLocalBundledInstaller(tempRoot);
            Assert.Equal(newVer, found);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }
}
