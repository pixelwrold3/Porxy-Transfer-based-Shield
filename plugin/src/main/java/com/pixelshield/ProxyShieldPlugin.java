package com.pixelshield;

import com.google.gson.JsonObject;
import com.google.inject.Inject;
import com.pixelshield.config.ConfigManager;
import com.pixelshield.logic.BackendProxyHandler;
import com.pixelshield.logic.MainProxyHandler;
import com.pixelshield.model.PlayerEntry;
import com.pixelshield.net.PanelClient;
import com.pixelshield.net.PeerServer;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.slf4j.Logger;

import java.nio.file.Path;
import java.util.Collection;
import java.util.Collections;
import java.util.concurrent.TimeUnit;

@Plugin(
        id = "proxy-shield",
        name = "ProxyTransferShield",
        version = "1.0.0",
        description = "Transfer-based dynamic kernel firewall & UID+IP whitelist bridge for Velocity",
        authors = {"pixelwrold3"}
)
public class ProxyShieldPlugin {
    private final ProxyServer server;
    private final Logger logger;
    private final Path dataDir;

    private ConfigManager config;
    private PanelClient panelClient;
    private PeerServer peerServer;
    private MainProxyHandler mainHandler;
    private BackendProxyHandler backendHandler;

    @Inject
    public ProxyShieldPlugin(ProxyServer server, Logger logger, @DataDirectory Path dataDir) {
        this.server = server;
        this.logger = logger;
        this.dataDir = dataDir;
    }

    @Subscribe
    public void onProxyInitialize(ProxyInitializeEvent event) {
        try {
            config = new ConfigManager(dataDir);
            config.loadOrCreate();
        } catch (Exception e) {
            logger.error("[ProxyShield] Failed to load config files: {}", e.getMessage());
            return;
        }

        if (!config.hasConfiguredSecret()) {
            logger.warn("==============================================================");
            logger.warn("  ProxyTransferShield config files generated!");
            logger.warn("  1. plugins/proxy-shield/server-setting.yml");
            logger.warn("  2. plugins/proxy-shield/web-connector.yml");
            logger.warn("  Add this proxy in the Web Panel, paste the secret into");
            logger.warn("  web-connector.yml, and restart the proxy.");
            logger.warn("==============================================================");
            return;
        }

        panelClient = new PanelClient(config, logger);
        peerServer = new PeerServer(config, panelClient);

        if (config.isMainProxy()) {
            mainHandler = new MainProxyHandler(server, logger, config, panelClient);
            server.getEventManager().register(this, mainHandler);
            registerTransferCommand();
        } else if (config.isBackendProxy()) {
            backendHandler = new BackendProxyHandler(server, logger, config, panelClient);
            server.getEventManager().register(this, backendHandler);
        } else {
            logger.error("[ProxyShield] Invalid proxy-type in server-setting.yml: {} (use mainproxy or backendproxy)", config.proxyType);
            return;
        }

        // Start allocated plugin-to-plugin port
        try {
            peerServer.start(new PeerServer.PeerHandler() {
                @Override
                public JsonObject onAllow(JsonObject body) {
                    return backendHandler != null ? backendHandler.handlePeerAllow(body) : null;
                }

                @Override
                public JsonObject onRelease(JsonObject body) {
                    return backendHandler != null ? backendHandler.handlePeerRelease(body) : null;
                }

                @Override
                public boolean hasPlayer(String uuid) {
                    if (mainHandler != null) return mainHandler.hasPlayer(uuid);
                    if (backendHandler != null) return backendHandler.hasPlayer(uuid);
                    return false;
                }

                @Override
                public boolean isPlayerOnline(String uuid, String username) {
                    if (uuid != null && !uuid.isBlank()) {
                        try {
                            if (server.getPlayer(java.util.UUID.fromString(uuid)).isPresent()) {
                                return true;
                            }
                        } catch (IllegalArgumentException ignored) {
                        }
                    }
                    if (username != null && !username.isBlank()) {
                        if (server.getPlayer(username).isPresent()) {
                            return true;
                        }
                    }
                    return false;
                }
            });
            logger.info("[ProxyShield] Peer listener started on {}:{}", config.pluginBindHost, config.pluginPort);
        } catch (Exception e) {
            logger.error("[ProxyShield] Failed to bind plugin-port {}:{}: {}", config.pluginBindHost, config.pluginPort, e.getMessage());
        }

        // Link to Web Panel asynchronously
        server.getScheduler().buildTask(this, this::connectToPanel).schedule();

        // Periodic heartbeat to Web Panel
        server.getScheduler().buildTask(this, () -> {
            if (!panelClient.linked) {
                connectToPanel();
                return;
            }
            try {
                Collection<PlayerEntry> active = mainHandler != null
                        ? mainHandler.getActiveEntries()
                        : (backendHandler != null ? backendHandler.getActiveEntries() : Collections.emptyList());
                java.util.List<JsonObject> liveOnline = new java.util.ArrayList<>();
                for (com.velocitypowered.api.proxy.Player p : server.getAllPlayers()) {
                    JsonObject o = new JsonObject();
                    o.addProperty("uuid", p.getUniqueId().toString().toLowerCase());
                    o.addProperty("username", p.getUsername());
                    liveOnline.add(o);
                }
                panelClient.heartbeat(server.getPlayerCount(), active, liveOnline);
            } catch (Exception e) {
                panelClient.linked = false;
                logger.warn("[ProxyShield] Heartbeat to web panel failed: {}", e.getMessage());
            }
        }).delay(config.heartbeatSeconds, TimeUnit.SECONDS)
          .repeat(config.heartbeatSeconds, TimeUnit.SECONDS)
          .schedule();

        // Mutual real-time sync & grace sweeper
        server.getScheduler().buildTask(this, () -> {
            if (mainHandler != null) mainHandler.sweepExpiredGrace();
            if (backendHandler != null) backendHandler.mutualSyncSweep();
        }).delay(config.syncIntervalSeconds, TimeUnit.SECONDS)
          .repeat(config.syncIntervalSeconds, TimeUnit.SECONDS)
          .schedule();
    }

    private void connectToPanel() {
        try {
            panelClient.link();
            logger.info("==============================================================");
            logger.info("   PLUGIN HAS BEEN LINKED FROM WEB PANEL!");
            logger.info("   Proxy   : {} ({})", panelClient.selfName, config.proxyType);
            logger.info("   Group   : {}", panelClient.groupName);
            logger.info("   Panel   : {}:{}", config.webIp, config.webPort);
            logger.info("   Firewall: {}", panelClient.firewallDriver);
            logger.info("==============================================================");
        } catch (Exception e) {
            panelClient.linked = false;
            logger.error("[ProxyShield] Could not link to Web Panel ({}:{}): {}", config.webIp, config.webPort, e.getMessage());
        }
    }

    private void registerTransferCommand() {
        CommandManager cm = server.getCommandManager();
        for (ConfigManager.TransferCommand tc : config.transferCommands) {
            if (tc.command == null || tc.command.isBlank()) continue;
            CommandMeta meta = cm.metaBuilder(tc.command)
                    .plugin(this)
                    .build();
            cm.register(meta, mainHandler.createCommandFor(tc));
            logger.info("[ProxyShield] Registered transfer command /{} -> {}:{}", tc.command, tc.ip, tc.port);
        }
    }

    public static Component brandedKick(String message) {
        return Component.empty()
                .append(Component.text("Mantra AntiHack System", NamedTextColor.RED, TextDecoration.BOLD))
                .append(Component.newline())
                .append(Component.text("powered by AngaraXPixel", NamedTextColor.DARK_GRAY))
                .append(Component.newline())
                .append(Component.newline())
                .append(Component.text("[", NamedTextColor.GRAY))
                .append(Component.text("»", NamedTextColor.RED, TextDecoration.BOLD))
                .append(Component.text("] ", NamedTextColor.GRAY))
                .append(Component.text(message, NamedTextColor.WHITE));
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        if (panelClient != null && panelClient.linked) {
            panelClient.disconnect();
        }
        if (peerServer != null) peerServer.stop();
        if (mainHandler != null) mainHandler.shutdown();
        if (backendHandler != null) backendHandler.shutdown();
    }
}
