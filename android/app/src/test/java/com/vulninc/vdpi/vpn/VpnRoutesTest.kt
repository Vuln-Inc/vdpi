package com.vulninc.vdpi.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet4Address
import java.net.InetAddress

class VpnRoutesTest {

    private fun ipv4ToUInt(addr: String): Long {
        val bytes = (InetAddress.getByName(addr) as Inet4Address).address
        return ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)
    }

    private fun prefixMask(prefixLen: Int): Long {
        if (prefixLen == 0) return 0L
        return (0xFFFF_FFFFL shl (32 - prefixLen)) and 0xFFFF_FFFFL
    }

    private fun contains(cidrAddr: String, prefixLen: Int, targetAddr: String): Boolean {
        val mask = prefixMask(prefixLen)
        return (ipv4ToUInt(cidrAddr) and mask) == (ipv4ToUInt(targetAddr) and mask)
    }

    @Test
    fun excludedIpv4RoutesNeverContainLoopbackOrInvalidPrefixes() {
        for ((addr, prefixLen) in VdpiVpnService.EXCLUDED_IPV4_ROUTES) {
            val inet = InetAddress.getByName(addr)
            assertTrue("Expected IPv4 address for $addr/$prefixLen", inet is Inet4Address)
            assertTrue("Prefix length out of bounds: $addr/$prefixLen", prefixLen in 0..32)
            // AOSP VpnService.Builder.check() throws IllegalArgumentException("Bad address")
            // for any loopback address passed to addRoute() / excludeRoute().
            assertFalse(
                "Loopback prefix $addr/$prefixLen crashes VpnService.Builder.excludeRoute on API 33+",
                inet.isLoopbackAddress,
            )
            val ipVal = ipv4ToUInt(addr)
            val mask = prefixMask(prefixLen)
            assertTrue(
                "Non-canonical host bits set in $addr/$prefixLen",
                (ipVal and mask) == ipVal,
            )
        }
    }

    @Test
    fun publicIpv4RoutesAreValidAndCoverTunEndpoints() {
        for ((addr, prefixLen) in VdpiVpnService.PUBLIC_IPV4_ROUTES) {
            val inet = InetAddress.getByName(addr)
            assertTrue("Expected IPv4 address for $addr/$prefixLen", inet is Inet4Address)
            assertTrue("Prefix length out of bounds: $addr/$prefixLen", prefixLen in 0..32)
            assertFalse("Public route must not be loopback: $addr/$prefixLen", inet.isLoopbackAddress)
            val ipVal = ipv4ToUInt(addr)
            val mask = prefixMask(prefixLen)
            assertTrue("Non-canonical host bits set in $addr/$prefixLen", (ipVal and mask) == ipVal)
        }

        for (endpoint in listOf(VdpiVpnService.TUN_IPV4_ADDR, VdpiVpnService.TUN_IPV4_DNS)) {
            assertFalse(
                "TUN endpoint $endpoint must not be excluded on API 33+",
                VdpiVpnService.EXCLUDED_IPV4_ROUTES.any { (addr, len) -> contains(addr, len, endpoint) },
            )
            assertTrue(
                "TUN endpoint $endpoint must be covered by PUBLIC_IPV4_ROUTES on API 26-32",
                VdpiVpnService.PUBLIC_IPV4_ROUTES.any { (addr, len) -> contains(addr, len, endpoint) },
            )
        }
    }
}
