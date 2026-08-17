# secret-query
A session-aware Secret Service query cli. It provides a persistent session across multiple invocations of secret-query, allowing Secret Service implementations to retain per-D-Bus-connection authorization. In the meantime, it uses client-server architecture to provide remote secret query.
