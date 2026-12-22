using System.Net;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Application.Unit.Tests;

public sealed class ReceiverAddressTests
{
    [Theory]
    [InlineData("10.1.0.5")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.254")]
    [InlineData("192.168.1.1")]
    [InlineData("fd00::1")]
    public void Private_addresses_are_always_allowed(string address)
    {
        Assert.True(ReceiverAddress.IsAllowed(IPAddress.Parse(address), allowPublic: false));
        Assert.True(ReceiverAddress.IsAllowed(IPAddress.Parse(address), allowPublic: true));
    }

    [Theory]
    [InlineData("20.207.76.238")]
    [InlineData("98.70.223.238")]
    [InlineData("172.32.0.1")]
    [InlineData("100.128.0.1")]
    public void Public_addresses_need_the_setting(string address)
    {
        Assert.False(ReceiverAddress.IsAllowed(IPAddress.Parse(address), allowPublic: false));
        Assert.True(ReceiverAddress.IsAllowed(IPAddress.Parse(address), allowPublic: true));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("100.100.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("168.63.129.16")]
    [InlineData("169.254.169.254")]
    [InlineData("192.0.0.8")]
    [InlineData("192.0.2.1")]
    [InlineData("192.88.99.1")]
    [InlineData("198.18.0.1")]
    [InlineData("198.51.100.1")]
    [InlineData("203.0.113.1")]
    [InlineData("224.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::1")]
    [InlineData("::ffff:20.207.76.238")]
    [InlineData("fe80::1")]
    [InlineData("2603:1040::1")]
    public void Reserved_and_public_ipv6_addresses_are_never_allowed(string address)
    {
        Assert.False(ReceiverAddress.IsAllowed(IPAddress.Parse(address), allowPublic: false));
        Assert.False(ReceiverAddress.IsAllowed(IPAddress.Parse(address), allowPublic: true));
    }
}
