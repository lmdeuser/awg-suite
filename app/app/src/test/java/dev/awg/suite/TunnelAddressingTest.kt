package dev.awg.suite

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class TunnelAddressingTest {
    @Test
    fun localDnsAvoidsTheTunnelSubnet() {
        assertEquals("10.254.0.1", TunnelAddressing.localDnsFor("10.255.0.2"))
        assertEquals("10.254.0.1", TunnelAddressing.localDnsFor("10.255.0.1"))
        assertEquals("10.255.0.1", TunnelAddressing.localDnsFor("100.114.145.146"))
        assertEquals("10.255.0.1", TunnelAddressing.localDnsFor("10.8.1.3"))
        for (addr in listOf("10.255.0.2", "10.255.0.254", "100.64.0.9", "10.254.0.9")) {
            assertNotEquals(addr, TunnelAddressing.localDnsFor(addr))
        }
    }

    @Test
    fun extractsBackupDefaultServerInlineCommentsAndValidatesIpv4() {
        val backupJson = """
            {
              "Servers": {
                "defaultServerIndex": 1,
                "serversList": [
                  {"defaultContainer": "amnezia-awg", "containers": [{"container": "amnezia-awg", "awg": {"last_config": "[Interface]\nAddress = 10.1.0.2/32\nMTU = 1280\nDNS = 9.9.9.9\n"}}]},
                  {"defaultContainer": "amnezia-awg2", "containers": [
                    {"container": "amnezia-wireguard", "wireguard": {"last_config": "[Interface]\nAddress = 10.2.0.2/32\nMTU = 1300\n"}},
                    {"container": "amnezia-awg2", "awg": {"last_config": "[Interface]\nAddress = 10.8.1.9/32 # tunnel ip\nMTU = 1360 ; jumbo\nDNS = 1.1.1.1, 1.0.0.1 # primary\n"}}
                  ]}
                ]
              }
            }
        """.trimIndent()
        val p = TunnelAddressing.extractInterfaceParams(backupJson)
        assertEquals("10.8.1.9", p.addressV4)
        assertEquals(1360, p.mtu)
        assertEquals("1.1.1.1, 1.0.0.1", p.dns)

        val badIp = TunnelAddressing.extractInterfaceParams("[Interface]\nAddress = 999.1.2.3/32\nMTU = 1400\n")
        assertEquals("10.255.0.2", badIp.addressV4)
        assertEquals(1400, badIp.mtu)

        val dotDns = TunnelAddressing.extractInterfaceParams(
            "[Interface]\nAddress = 10.9.0.5/32\nDNS = 1.1.1.1@853#cloudflare-dns.com, 9.9.9.9#dns.quad9.net # comment\n",
        )
        assertEquals("10.9.0.5", dotDns.addressV4)
        assertEquals("1.1.1.1@853#cloudflare-dns.com, 9.9.9.9#dns.quad9.net", dotDns.dns)

        val flatBackup = """{"Servers/defaultServerIndex":0,"Servers/serversList":[{"containers":[{"awg":{"last_config":"[Interface]\nAddress = 10.7.0.3/32\nMTU = 1320\n"}}]}]}"""
        val fb = TunnelAddressing.extractInterfaceParams(flatBackup)
        assertEquals("10.7.0.3", fb.addressV4)
        assertEquals(1320, fb.mtu)

        val schemeless = TunnelAddressing.extractInterfaceParams("AAAA_schemeless_b64") { "[Interface]\nAddress = 10.6.0.4/32\nMTU = 1340\n" }
        assertEquals("10.6.0.4", schemeless.addressV4)
        assertEquals(1340, schemeless.mtu)
    }
}
