package ir.mmgghh.sshproxy;

final class Reconnect {
    private int delay = 2;
    int nextDelay(long liveMillis) {
        if (liveMillis >= 30000) delay = 2;
        int previous = delay;
        delay = Math.min(30, delay * 2);
        return previous;
    }
}
