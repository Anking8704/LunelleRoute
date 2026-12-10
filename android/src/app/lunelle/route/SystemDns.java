package app.lunelle.route;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;

/** Owns the effective system resolver list for one VPN session. Access on the service executor. */
final class SystemDns {
  private long lastNetwork;
  private Set<String> lastServers;
  private boolean lastPrivate, lastEncrypted;
  private String lastHost;

  // null means the current list is already installed. An empty string explicitly clears it.
  String update(long network, Collection<InetAddress> addresses, boolean encryptedOnly) {
    return update(network, addresses, encryptedOnly, false, null);
  }

  String update(long network, Collection<InetAddress> addresses, boolean encryptedOnly,
      boolean privateActive, String privateHost) {
    Set<String> next = new LinkedHashSet<>();
    if (!encryptedOnly) {
      for (InetAddress address : addresses) next.add(endpoint(address));
    }
    if (network == lastNetwork && next.equals(lastServers) && lastPrivate == privateActive
        && lastEncrypted == encryptedOnly && java.util.Objects.equals(lastHost, privateHost)) return null;
    lastPrivate = privateActive;
    lastEncrypted = encryptedOnly;
    lastHost = privateHost;
    lastNetwork = network;
    lastServers = next;
    return encryptedOnly || privateActive || (privateHost != null && !privateHost.isEmpty())
        ? "" : String.join(",", next);
  }

  static String endpoint(InetAddress address) {
    String host = address.getHostAddress();
    if (!(address instanceof Inet6Address)) return host + ":53";
    Inet6Address ipv6 = (Inet6Address) address;
    int zone = host.indexOf('%');
    if (zone >= 0) host = host.substring(0, zone);
    if (ipv6.getScopeId() > 0) host += "%" + ipv6.getScopeId();
    return "[" + host + "]:53";
  }
}
