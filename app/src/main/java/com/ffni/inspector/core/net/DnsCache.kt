package com.ffni.inspector.core.net

import java.util.concurrent.ConcurrentHashMap

/**
 * Bounded, process-local DNS correlation cache. Maps observed destination IPs
 * back to the most recent hostname the game resolved.
 */
class DnsCache(private val maxEntries: Int = 4096) {

    private val ipToHostname = ConcurrentHashMap<String, String>()

    fun recordAnswer(ip: String, hostname: String) {
        if (ip.isBlank() || hostname.isBlank()) return
        if (ipToHostname.size >= maxEntries && !ipToHostname.containsKey(ip)) {
            // Cheap eviction: drop an arbitrary entry to stay bounded.
            ipToHostname.keys.firstOrNull()?.let { ipToHostname.remove(it) }
        }
        ipToHostname[ip] = hostname
    }

    fun hostnameFor(ip: String): String? = ipToHostname[ip]

    fun clear() = ipToHostname.clear()
}
