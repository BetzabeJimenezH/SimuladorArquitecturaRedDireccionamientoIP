import java.io.*;
import java.nio.*;
import java.nio.channels.*;

public class SecurityDashboard {

    static final String SHM_FILE = "alerts_shm.dat";
    static final int    SHM_SIZE = 4096;

    public static void main(String[] args) throws Exception {

        System.out.println("[Dashboard] Esperando alertas de seguridad...\n");
        System.out.println("╔══════════════════════════════════════════════════════╗");
        System.out.println("║          IDS - Security Alert Dashboard              ║");
        System.out.println("╚══════════════════════════════════════════════════════╝\n");

        File shmFile = new File(SHM_FILE);
        while (!shmFile.exists()) {
            System.out.print(".");
            Thread.sleep(500);
        }

        // Pequeña pausa para que el monitor inicialice el archivo
        Thread.sleep(500);

        try (RandomAccessFile file    = new RandomAccessFile(SHM_FILE, "r");
             FileChannel      channel = file.getChannel()) {

            MappedByteBuffer shm = channel.map(
                    FileChannel.MapMode.READ_ONLY, 0, SHM_SIZE);

            int lastAlertRead = 0;

            while (true) {

                // Sin FileLock — solo remap para ver datos frescos
                shm.position(0);
                int totalAlerts = shm.getInt();

                if (totalAlerts > lastAlertRead) {
                    for (int i = lastAlertRead; i < totalAlerts; i++) {

                        shm.position(4 + i * 400);
                        byte[] buf = new byte[400];
                        shm.get(buf);

                        String alert = new String(buf).trim().replace("\0", "");
                        if (!alert.isEmpty()) {
                            if (alert.contains("HIGH")) {
                                System.out.println("  ⚠  " + alert + "  << ALTA PRIORIDAD");
                            } else {
                                System.out.println("  •  " + alert);
                            }
                        }
                    }
                    lastAlertRead = totalAlerts;

                    if (totalAlerts >= 10) {
                        System.out.println("\n[Dashboard] Sesión de monitoreo completa.");
                        break;
                    }
                }

                Thread.sleep(500);
            }
        }
    }
}