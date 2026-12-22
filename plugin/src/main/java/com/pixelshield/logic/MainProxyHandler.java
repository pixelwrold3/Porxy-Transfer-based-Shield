package com.pixelshield.logic;

import com.google.gson.JsonObject;
import com.pixelshield.config.ConfigManager;
import com.pixelshield.model.PlayerEntry;
import com.pixelshield.net.PanelClient;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.player.ServerConnectedEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.util.*;
import java.util.concurrent.*;

/**
 * Logic for proxy-type = mainproxy.
 * Leaves JPremium completely untouched: only links players AFTER they join an
 * auth-passed server (e.g. "lobby"). Pushes { uuid, username, ip } to every
 * backendproxy plugin in the group so backendproxy can whitelist UID locally
 * and ask the Web Panel to kernel-whitelist IP.
 */
public class MainProxyHandler {
    private final ProxyServer server;
    private final Logger logger;
    private final ConfigManager config;
    private final PanelClient panel;
    private final ExecutorService async = Executors.newCachedThreadPool();

    private final Map<String, PlayerEntry> players = new ConcurrentHashMap<>();

    public MainProxyHandler(ProxyServer server, Logger logger, ConfigManager config, PanelClient panel) {
        this.server = server;
        this.logger = logger;
        this.config = config;
        this.panel = panel;
    }

    public Collection<PlayerEntry> getActiveEntries() {
        return players.values();
    }

    public boolean hasPlayer(String uuid) {
        PlayerEntry entry = players.get(uuid.toLowerCase());
        if (entry == null) return false;
        if ("ACTIVE".equals(entry.state)) return true;
        return entry.isInGrace(System.currentTimeMillis());
    }

    @Subscribe
    public void onServerConnected(ServerConnectedEvent event) {
        Player player = event.getPlayer();
        String serverName = event.getServer().getServerInfo().getName();
        if (!config.isAuthPassedServer(serverName)) {
            return; // Wait until player leaves loginserver-1 / passes JPremium!
        }

        String uuid = player.getUniqueId().toString().toLowerCase();
        String username = player.getUsername();
        String ip = extractIp(player);
        if (ip == null) return;

        PlayerEntry entry = players.compute(uuid, (k, existing) -> {
            if (existing == null) return new PlayerEntry(uuid, username, ip, "mainproxy");
            existing.state = "ACTIVE";
            existing.lastSeen = System.currentTimeMillis();
            existing.graceUntil = 0L;
            return existing;
        });

        if (config.debug) {
            logger.info("[Shield] Linked authenticated player {} ({}) ip={} via {}", username, uuid, ip, serverName);
        }
        async.submit(() -> pushAllowToBackends(entry));
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        Player player = event.getPlayer();
        String uuid = player.getUniqueId().toString().toLowerCase();
        PlayerEntry entry = players.get(uuid);
        if (entry == null) return;

        entry.state = "GRACE";
        entry.graceUntil = System.currentTimeMillis() + (config.graceSeconds * 1000L);
        if (config.debug) {
            logger.info("[Shield] {} disconnected from mainproxy, entering {}s grace window", entry.username, config.graceSeconds);
        }
    }

    public void sweepExpiredGrace() {
        long now = System.currentTimeMillis();
        List<PlayerEntry> expired = new ArrayList<>();
        for (PlayerEntry e : players.values()) {
            if ("GRACE".equals(e.state) && now >= e.graceUntil) {
                expired.add(e);
            }
        }
        for (PlayerEntry e : expired) {
            players.remove(e.uuid);
            async.submit(() -> pushReleaseToBackends(e));
        }
    }

    private void pushAllowToBackends(PlayerEntry entry) {
        JsonObject body = new JsonObject();
        body.addProperty("uuid", entry.uuid);
        body.addProperty("username", entry.username);
        body.addProperty("ip", entry.ip);
        body.addProperty("source", "mainproxy");

        List<PanelClient.PeerInfo> backends = panel.getPeersByType("backendproxy");
        boolean sentAny = false;
        for (PanelClient.PeerInfo peer : backends) {
            boolean ok = panel.callPeerPost(peer, "/peer/allow", body);
            if (ok) sentAny = true;
            else if (config.debug) {
                logger.warn("[Shield] Failed to reach backendproxy {} at {}:{}", peer.name, peer.host, peer.pluginPort);
            }
        }
        if (!sentAny) {
            // Fallback: let panel know directly so UI & kernel still reflect it
            panel.whitelist(entry.ip, entry.uuid, entry.username, "ACTIVE");
        }
    }

    private void pushReleaseToBackends(PlayerEntry entry) {
        JsonObject body = new JsonObject();
        body.addProperty("uuid", entry.uuid);
        body.addProperty("username", entry.username);
        body.addProperty("ip", entry.ip);

        List<PanelClient.PeerInfo> backends = panel.getPeersByType("backendproxy");
        for (PanelClient.PeerInfo peer : backends) {
            panel.callPeerPost(peer, "/peer/release", body);
        }
        panel.unwhitelist(entry.ip, entry.uuid, entry.username, "mainproxy_expired");
    }

    public SimpleCommand createTransferCommand() {
        return new SimpleCommand() {
            @Override
            public void execute(Invocation invocation) {
                if (!(invocation.source() instanceof Player player)) {
                    invocation.source().sendMessage(Component.text("Only players can use this command.", NamedTextColor.RED));
                    return;
                }
                String uuid = player.getUniqueId().toString().toLowerCase();
                PlayerEntry entry = players.get(uuid);
                if (entry == null) {
                    // Auto-register if player is already sitting in an auth-passed server (e.g. lobby)
                    String curServer = player.getCurrentServer()
                            .map(sc -> sc.getServerInfo().getName())
                            .orElse(null);
                    String ip = extractIp(player);
                    if (curServer != null && config.isAuthPassedServer(curServer) && ip != null) {
                        entry = new PlayerEntry(uuid, player.getUsername(), ip, "mainproxy");
                        players.put(uuid, entry);
                    } else {
                        player.sendMessage(Component.text("Please finish logging in before transferring.", NamedTextColor.RED));
                        return;
                    }
                }
                final PlayerEntry finalEntry = entry;

                List<PanelClient.PeerInfo> backends = panel.getPeersByType("backendproxy").stream()
                        .filter(p -> p.online && p.host != null && !p.host.isBlank() && !p.runningTcpPorts.isEmpty())
                        .toList();

                if (backends.isEmpty()) {
                    player.sendMessage(Component.text("No backend proxy is currently online.", NamedTextColor.RED));
                    return;
                }

                String[] args = invocation.arguments();
                PanelClient.PeerInfo target;
                if (args.length >= 1) {
                    String requested = args[0].trim();
                    target = backends.stream()
                            .filter(p -> p.name.equalsIgnoreCase(requested))
                            .findFirst()
                            .orElse(null);
                    if (target == null) {
                        String names = String.join(", ", backends.stream().map(p -> p.name).toList());
                        player.sendMessage(Component.text("Unknown backend '" + requested + "'. Online: " + names, NamedTextColor.RED));
                        return;
                    }
                } else {
                    target = backends.get(0);
                }

        async.submit(() -> {
                    // Always persist in Web Panel FIRST so backendproxy fallback verify succeeds even if peer port is blocked
                    finalEntry.state = "ACTIVE";
                    finalEntry.graceUntil = System.currentTimeMillis() + (config.graceSeconds * 1000L);
                    panel.whitelist(finalEntry.ip, finalEntry.uuid, finalEntry.username, "ACTIVE");
                    pushAllowToBackends(finalEntry);
                    int port = target.runningTcpPorts.get(0);
                    player.sendMessage(Component.text("Transferring to " + target.name + "...", NamedTextColor.GREEN));
                    try {
                        player.transferToHost(new InetSocketAddress(target.host, port));
                    } catch (Throwable t) {
                        player.sendMessage(Component.text("Transfer requires Minecraft 1.20.5+ (or Geyser transfer).", NamedTextColor.YELLOW));
                    }
                });
            }

            @Override
            public List<String> suggest(Invocation invocation) {
                return panel.getPeersByType("backendproxy").stream()
                        .filter(p -> p.online)
                        .map(p -> p.name)
                        .toList();
            }
        };
    }

    public static String extractIp(Player player) {
        InetSocketAddress addr = player.getRemoteAddress();
        if (addr == null || addr.getAddress() == null) return null;
        String ip = addr.getAddress().getHostAddress();
        if (ip.startsWith("::ffff:")) ip = ip.substring(7);
        return ip;
    }

    public void shutdown() {
        async.shutdownNow();
    }
}
