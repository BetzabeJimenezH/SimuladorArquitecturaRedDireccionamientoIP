import java.io.*;
import java.nio.*;
import java.nio.channels.*;
import java.time.LocalTime;
import java.util.Random;

public class SecurityMonitor {

    static final String SHM_FILE  = "alerts_shm.dat";
    static final int    SHM_SIZE  = 4096;   // 4 KB de memoria compartida
    static final int    MAX_ALERTS = 10;

    // Layout del buffer (protocolo de comunicación):
    // [0..3]   → int: número de alertas escritas
    // [4..4099]→ String: alertas separadas por '\n' (máx 400 chars c/u)

    public static void main(String[] args) throws Exception {

        System.out.println("[Monitor] Iniciando monitor de seguridad...");

        // 1. Crear/abrir el archivo que actuará como segmento compartido
        try (RandomAccessFile file    = new RandomAccessFile(SHM_FILE, "rw");
             FileChannel      channel = file.getChannel()) {

            file.setLength(SHM_SIZE);

            // 2. Mapear el archivo a memoria RAM → aquí está la magia
            MappedByteBuffer shm = channel.map(
                    FileChannel.MapMode.READ_WRITE, 0, SHM_SIZE);

            String[] eventTypes = {
                "BRUTE_FORCE", "SQL_INJECTION", "PORT_SCAN",
                "XSS_ATTEMPT", "PRIVILEGE_ESCALATION"
            };
            Random rng = new Random();
            int alertCount = 0;

            while (alertCount < MAX_ALERTS) {

                // 3. Adquirir lock exclusivo antes de escribir (evita race condition)
                try (FileLock lock = channel.lock()) {

                    String type = eventTypes[rng.nextInt(eventTypes.length)];
                    String ip   = "192.168." + rng.nextInt(255) + "." + rng.nextInt(255);
                    String alert = String.format(
                            "[%s] %-22s  src=%s  severity=%s",
                            LocalTime.now().toString().substring(0,8),
                            type, ip,
                            rng.nextInt(3) == 0 ? "HIGH" : "MEDIUM"
                    );

                    System.out.println("[Monitor] Escribiendo alerta: " + alert);

                    // 4. Escribir en memoria compartida
                    alertCount++;
                    shm.position(0);
                    shm.putInt(alertCount);          // primeros 4 bytes = contador

                    shm.position(4 + (alertCount - 1) * 400);
                    byte[] data = alert.getBytes();
                    shm.put(data);

                    shm.force(); // flush a disco/memoria física

                } // lock se libera automáticamente aquí (try-with-resources)

                Thread.sleep(1500); // simular detección cada 1.5 segundos
            }

            System.out.println("[Monitor] Monitoreo completado. " + alertCount + " alertas generadas.");
        }
    }
}