package opensuite.lab;

import javax.swing.SwingUtilities;
import java.util.concurrent.CountDownLatch;
import opensuite.core.Settings;
import opensuite.ui.Theme;
import opensuite.ui.api.SettingsHost;

/** Dedicated entry point. The qualification driver shares the same startup and shutdown paths. */
public final class LabMain implements AutoCloseable {
    final Session session;
    private final Policy policy;
    LabWindow window;
    final CountDownLatch stop=new CountDownLatch(1);
    LabMain(String origin) throws Exception {
        policy=Policy.admit(origin);
        session=new Session();
    }
    void start() throws Exception {session.start(policy);}
    void open() throws Exception {
        Theme.install();
        start();
        SettingsHost settingsHost=SettingsHost.of(new Settings(),session.capabilities());
        SwingUtilities.invokeAndWait(()->window=LabWindow.open(session,session,settingsHost,stop::countDown));
    }
    @Override public void close() throws Exception {
        try{session.close();}
        finally{if(window!=null) SwingUtilities.invokeAndWait(window::dispose);}
        System.out.println("CLOSED "+session.metrics());
    }
    public static void main(String[] args) throws Exception {
        Policy.require(args.length==1);
        try(var app=new LabMain(args[0])) {
            app.open();
            app.stop.await();
        }
    }
}
