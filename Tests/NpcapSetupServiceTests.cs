using System.IO;
using ATSisNetworkScanningSystem.Core.Services;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class NpcapSetupServiceTests
{
    [Fact]
    public void FindLocalBundledInstaller_FindsNewestValidPeNpcapExeInDriversFolder()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"atsis_npcap_test_{Guid.NewGuid():N}");
        string driversDir = Path.Combine(tempRoot, "Drivers");
        Directory.CreateDirectory(driversDir);

        try
        {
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

    [Fact]
    public void IsValidLocalExecutable_RejectsNonPeOrTooSmallFiles()
    {
        string tempFile = Path.Combine(Path.GetTempPath(), $"atsis_invalid_{Guid.NewGuid():N}.exe");
        try
        {
            File.WriteAllText(tempFile, "not a real executable");
            Assert.False(NpcapSetupService.IsValidLocalExecutable(tempFile));
        }
        finally
        {
            if (File.Exists(tempFile))
                File.Delete(tempFile);
        }
    }
}
