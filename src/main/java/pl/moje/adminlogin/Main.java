package pl.moje.adminlogin;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.Location;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.entity.EntityTargetEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerLoginEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerSwapHandItemsEvent;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitRunnable;
import org.bukkit.scheduler.BukkitTask;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public class Main extends JavaPlugin implements Listener {

    private static final int ITERACJE = 120_000;

    // Komendy dozwolone, gdy admin jest jeszcze niezalogowany
    private static final Set<String> DOZWOLONE = new HashSet<>(
            Arrays.asList("adminlogin", "alogin"));

    // Admini, którzy w tej chwili są ZABLOKOWANI (jeszcze się nie zalogowali)
    private final Set<UUID> zablokowani = ConcurrentHashMap.newKeySet();
    private final Map<UUID, Integer> proby = new HashMap<>();
    private final Map<UUID, BukkitTask> zadania = new HashMap<>();

    private File plikAdminow;
    private YamlConfiguration admini;

    // ===================== START =====================

    @Override
    public void onEnable() {
        saveDefaultConfig();
        plikAdminow = new File(getDataFolder(), "admini.yml");
        admini = YamlConfiguration.loadConfiguration(plikAdminow);
        Bukkit.getPluginManager().registerEvents(this, this);
        getLogger().info("AdminLogin wlaczony.");
    }

    // ===================== NARZĘDZIA =====================

    private String m(String klucz) {
        String t = getConfig().getString("wiadomosci." + klucz, klucz);
        return ChatColor.translateAlternateColorCodes('&', t);
    }

    private String klucz(String nick) {
        return "admini." + nick.toLowerCase();
    }

    private boolean zablokowany(Player p) {
        return zablokowani.contains(p.getUniqueId());
    }

    // Kto musi się logować: OP albo ktoś z permisją adminlogin.wymagane
    private boolean wymagaLogowania(Player p) {
        return p.isOp() || p.hasPermission("adminlogin.wymagane");
    }

    private void zapisz() {
        try {
            admini.save(plikAdminow);
        } catch (IOException e) {
            getLogger().severe("Nie udalo sie zapisac admini.yml: " + e.getMessage());
        }
    }

    private byte[] pbkdf2(char[] haslo, byte[] sol, int iteracje) {
        try {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return f.generateSecret(new PBEKeySpec(haslo, sol, iteracje, 256)).getEncoded();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // Zapis: iteracje:sol:hash (hasło nigdy nie jest zapisane wprost)
    private String zahaszuj(String haslo) {
        byte[] sol = new byte[16];
        new SecureRandom().nextBytes(sol);
        byte[] hash = pbkdf2(haslo.toCharArray(), sol, ITERACJE);
        return ITERACJE + ":"
                + Base64.getEncoder().encodeToString(sol) + ":"
                + Base64.getEncoder().encodeToString(hash);
    }

    private boolean sprawdz(String haslo, String zapisane) {
        try {
            String[] c = zapisane.split(":");
            int iter = Integer.parseInt(c[0]);
            byte[] sol = Base64.getDecoder().decode(c[1]);
            byte[] oczekiwany = Base64.getDecoder().decode(c[2]);
            byte[] podany = pbkdf2(haslo.toCharArray(), sol, iter);
            return MessageDigest.isEqual(oczekiwany, podany);
        } catch (Exception e) {
            return false;
        }
    }

    private void odblokuj(Player p) {
        zablokowani.remove(p.getUniqueId());
        proby.remove(p.getUniqueId());
        BukkitTask t = zadania.remove(p.getUniqueId());
        if (t != null) {
            t.cancel();
        }
    }

    // ===================== WEJŚCIE / WYJŚCIE =====================

    // Nie pozwól drugiej osobie wejść na nick, który już jest online
    @EventHandler
    public void onLogin(PlayerLoginEvent e) {
        Player juz = Bukkit.getPlayerExact(e.getPlayer().getName());
        if (juz != null && !juz.getUniqueId().equals(e.getPlayer().getUniqueId())) {
            e.disallow(PlayerLoginEvent.Result.KICK_OTHER, m("nick-zajety"));
        }
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent e) {
        final Player p = e.getPlayer();
        zablokowani.remove(p.getUniqueId());

        // Zwykły gracz: nic się nie dzieje
        if (!wymagaLogowania(p)) {
            return;
        }

        zablokowani.add(p.getUniqueId());
        final int timeout = getConfig().getInt("timeout-sekundy", 60);

        BukkitTask stare = zadania.remove(p.getUniqueId());
        if (stare != null) {
            stare.cancel();
        }

        BukkitTask t = new BukkitRunnable() {
            int minelo = 0;

            @Override
            public void run() {
                if (!p.isOnline() || !zablokowany(p)) {
                    cancel();
                    return;
                }
                if (minelo >= timeout) {
                    p.kickPlayer(m("timeout"));
                    cancel();
                    return;
                }
                boolean maHaslo = admini.contains(klucz(p.getName()));
                p.sendMessage(maHaslo ? m("prosba") : m("brak-hasla"));
                minelo += 5;
            }
        }.runTaskTimer(this, 0L, 100L); // co 5 sekund

        zadania.put(p.getUniqueId(), t);
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        UUID id = e.getPlayer().getUniqueId();
        zablokowani.remove(id);
        proby.remove(id);
        BukkitTask t = zadania.remove(id);
        if (t != null) {
            t.cancel();
        }
    }

    // ===================== KOMENDY =====================

    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] a) {
        String nazwa = cmd.getName().toLowerCase();

        if (nazwa.equals("adminpass")) {
            return komendaPass(sender, a);
        }

        if (!(sender instanceof Player)) {
            sender.sendMessage("Tylko dla graczy.");
            return true;
        }
        Player p = (Player) sender;

        if (nazwa.equals("adminlogin")) {
            logowanie(p, a);
            return true;
        }
        return false;
    }

    private void logowanie(Player p, String[] a) {
        if (!zablokowany(p)) {
            p.sendMessage(m("juz-zalogowany"));
            return;
        }
        if (a.length != 1) {
            p.sendMessage(m("uzycie"));
            return;
        }
        String zapisane = admini.getString(klucz(p.getName()));
        if (zapisane == null) {
            p.sendMessage(m("brak-hasla"));
            return;
        }
        if (sprawdz(a[0], zapisane)) {
            odblokuj(p);
            p.sendMessage(m("zalogowano"));
            return;
        }
        int max = getConfig().getInt("max-prob", 5);
        int ile = proby.merge(p.getUniqueId(), 1, Integer::sum);
        if (ile >= max) {
            p.kickPlayer(m("za-duzo-prob"));
        } else {
            p.sendMessage(m("zle-haslo").replace("%ile%", String.valueOf(max - ile)));
        }
    }

    // /adminpass <nick> <hasło> - z konsoli albo przez zalogowanego admina
    private boolean komendaPass(CommandSender s, String[] a) {
        if (s instanceof Player && zablokowany((Player) s)) {
            s.sendMessage(m("pass-brak-uprawnien"));
            return true;
        }
        if (a.length != 2) {
            s.sendMessage(m("pass-uzycie"));
            return true;
        }
        int min = getConfig().getInt("min-dlugosc-hasla", 8);
        if (a[1].length() < min) {
            s.sendMessage(m("pass-krotkie").replace("%min%", String.valueOf(min)));
            return true;
        }
        admini.set(klucz(a[0]), zahaszuj(a[1]));
        zapisz();
        s.sendMessage(m("pass-ustawione").replace("%nick%", a[0]));
        return true;
    }

    // ===================== BLOKADY DLA NIEZALOGOWANYCH ADMINÓW =====================

    @EventHandler(priority = EventPriority.LOWEST)
    public void onKomenda(PlayerCommandPreprocessEvent e) {
        if (!zablokowany(e.getPlayer())) {
            return;
        }
        String tresc = e.getMessage().substring(1).split(" ")[0].toLowerCase();
        if (tresc.contains(":")) {
            tresc = tresc.substring(tresc.indexOf(':') + 1);
        }
        if (!DOZWOLONE.contains(tresc)) {
            e.setCancelled(true);
            e.getPlayer().sendMessage(m("zablokowane"));
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onChat(AsyncPlayerChatEvent e) {
        if (zablokowany(e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onMove(PlayerMoveEvent e) {
        if (!zablokowany(e.getPlayer())) {
            return;
        }
        Location z = e.getFrom();
        Location d = e.getTo();
        if (d != null && (z.getX() != d.getX() || z.getY() != d.getY() || z.getZ() != d.getZ())) {
            e.setTo(z);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteract(PlayerInteractEvent e) {
        if (zablokowany(e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInteractEntity(PlayerInteractEntityEvent e) {
        if (zablokowany(e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onBreak(BlockBreakEvent e) {
        if (zablokowany(e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPlace(BlockPlaceEvent e) {
        if (zablokowany(e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDrop(PlayerDropItemEvent e) {
        if (zablokowany(e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onSwap(PlayerSwapHandItemsEvent e) {
        if (zablokowany(e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onPickup(EntityPickupItemEvent e) {
        if (e.getEntity() instanceof Player && zablokowany((Player) e.getEntity())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInvClick(InventoryClickEvent e) {
        if (e.getWhoClicked() instanceof Player && zablokowany((Player) e.getWhoClicked())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onInvOpen(InventoryOpenEvent e) {
        if (e.getPlayer() instanceof Player && zablokowany((Player) e.getPlayer())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamage(EntityDamageEvent e) {
        if (e.getEntity() instanceof Player && zablokowany((Player) e.getEntity())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onDamageBy(EntityDamageByEntityEvent e) {
        if (e.getDamager() instanceof Player && zablokowany((Player) e.getDamager())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onTarget(EntityTargetEvent e) {
        if (e.getTarget() instanceof Player && zablokowany((Player) e.getTarget())) {
            e.setCancelled(true);
        }
    }
}
