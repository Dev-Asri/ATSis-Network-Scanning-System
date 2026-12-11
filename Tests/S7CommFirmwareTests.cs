using System.Buffers.Binary;
using System.Text;
using ATSisNetworkScanningSystem.Probes.Active;
using Xunit;

namespace ATSisNetworkScanningSystem.Tests;

public sealed class S7CommFirmwareTests
{
    [Fact]
    public void TryParseOrderCodeVersion_S71200SpacePadding_RejectsBogusV12_32_32AndReturnsHwRev12()
    {
        // Gerçek saha kaydı: 6ES7 214-1AG40-0XB0 -> V1=12 (0x0C), V2=32 (0x20), V3=32 (0x20)
        bool ok = S7CommProbe.TryParseOrderCodeVersion(12, 32, 32, out var fw, out var hwRev);

        Assert.True(ok);
        Assert.Equal(string.Empty, fw);
        Assert.Equal(12, hwRev);
    }

    [Fact]
    public void TryParseOrderCodeVersion_ValidClassicVersion_FormatsPaddedFirmware()
    {
        bool ok = S7CommProbe.TryParseOrderCodeVersion(4, 5, 0, out var fw, out var hwRev);

        Assert.True(ok);
        Assert.Equal("V04.05.00", fw);
        Assert.Null(hwRev);
    }

    [Fact]
    public void ParseSzl0011Record_Index0007BinaryVersion_ExtractsV04_05_00()
    {
        byte[] rec = new byte[28];
        BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(0, 2), 0x0007); // Temel Firmware
        rec[24] = (byte)'V';
        rec[25] = 4;
        rec[26] = 5;
        rec[27] = 0;

        var parsed = S7CommProbe.ParseSzl0011Record(rec);

        Assert.NotNull(parsed);
        Assert.Equal((ushort)0x0007, parsed!.Value.Index);
        Assert.Equal("V04.05.00", parsed.Value.FirmwareVersion);
    }

    [Fact]
    public void ParseSzl0011Record_Index0007AsciiFirmwareString_ExtractsFullString()
    {
        byte[] rec = new byte[28];
        BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(0, 2), 0x0007);
        Encoding.ASCII.GetBytes("V 04.05.00          ").CopyTo(rec, 2);

        var parsed = S7CommProbe.ParseSzl0011Record(rec);

        Assert.NotNull(parsed);
        Assert.Equal("V04.05.00", parsed!.Value.FirmwareVersion);
    }

    [Theory]
    [InlineData("6ES7 214-1AG40-0XB0", "V04.03.00", "TIA Portal V15.1")]
    [InlineData("6ES7 214-1AG40-0XB0", "V04.05.00", "TIA Portal V17")]
    [InlineData("6ES7 515-2AM02-0AB0", "V02.09.04", "TIA Portal V17")]
    public void EstimateMinimumEngineeringTool_MapsKnownSiemensCpuAndFirmware(string mlfb, string fw, string expectedSub)
    {
        string result = S7CommProbe.EstimateMinimumEngineeringTool(mlfb, fw);
        Assert.Contains(expectedSub, result, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("S7CommPlus", result, StringComparison.OrdinalIgnoreCase);
    }
}
