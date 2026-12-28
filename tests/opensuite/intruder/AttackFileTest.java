package opensuite.intruder;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** Tests saving an Intruder attack and reading it back. */
public final class AttackFileTest {

    private static HttpMessage msg(String s) { return new HttpMessage(s.getBytes(StandardCharsets.ISO_8859_1)); }

    private static byte[] write(String title, List<String> cols, Class<?>[] classes, List<ResultsWindow.Result> rows) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            AttackFile.write(bytes, title, cols, classes, rows);
            return bytes.toByteArray();
        } catch (IOException e) { throw new IllegalStateException(e); }
    }

    private static AttackFile.Saved read(byte[] b) {
        try { return AttackFile.read(new ByteArrayInputStream(b)); }
        catch (IOException e) { throw new IllegalStateException(e); }
    }

    public void run() {
        Harness.suite("intruder attack file");

        Harness.test("an attack reads back as it was saved", () -> {
            HttpService svc = new HttpService("example.com", 8443, true);
            List<ResultsWindow.Result> rows = List.of(
                    new ResultsWindow.Result(0, null, svc, msg("GET / HTTP/1.1\r\n\r\n"), msg("HTTP/1.1 200 OK\r\n\r\nhi"),
                            200, 2, 31L, null, new Object[]{true, 4, "tokén", null}, 123456L, 15L),
                    new ResultsWindow.Result(1, "admin", svc, msg("GET /admin HTTP/1.1\r\n\r\n"), null,
                            0, 0, 5L, "timed out", new Object[]{false, 0, "", null}));
            AttackFile.Saved s = read(write("attack 3", List.of("welcome", "count", "token", "spare"),
                    new Class<?>[]{Boolean.class, Integer.class, String.class, String.class}, rows));

            Expect.equal(s.title(), "attack 3", "title");
            Expect.equal(s.extraColumns(), List.of("welcome", "count", "token", "spare"), "column names");
            Expect.isTrue(s.extraClasses()[0] == Boolean.class && s.extraClasses()[1] == Integer.class
                    && s.extraClasses()[2] == String.class, "column classes");
            Expect.equal(s.results().size(), 2, "row count");
            ResultsWindow.Result a = s.results().get(0);
            Expect.equal(a.sentAt(), 123456L, "original send time");
            Expect.equal(a.firstByte(), 15L, "first byte time");
            Expect.equal(a.payload(), null, "baseline has no payload");
            Expect.equal(a.svc().host() + ":" + a.svc().port() + ":" + a.svc().secure(), "example.com:8443:true", "service");
            Expect.equal(new String(a.response().raw(), StandardCharsets.ISO_8859_1), "HTTP/1.1 200 OK\r\n\r\nhi", "response bytes");
            Expect.equal(a.extra()[0], Boolean.TRUE, "boolean cell");
            Expect.equal(a.extra()[1], 4, "integer cell");
            Expect.equal(a.extra()[2], "tokén", "text cell keeps non-ASCII");
            Expect.equal(a.extra()[3], null, "empty cell");
            ResultsWindow.Result b = s.results().get(1);
            Expect.equal(b.payload(), "admin", "payload");
            Expect.isTrue(b.response() == null, "no response stays none");
            Expect.equal(b.error(), "timed out", "error");
            Expect.equal(b.millis(), 5L, "time");
        });

        Harness.test("HTTP diagnostics survive saving without the actual response", () -> {
            var result = new ResultsWindow.Result(1, "", null, null, null, 200, 12, 81L, null,
                    new Object[]{"example"}, 0, -1, 31L, "HTTP/2");
            var row = read(write("t", List.of("example"), new Class<?>[]{String.class}, List.of(result))).results().get(0);
            var cells = ResultsWindow.cells(row, RunStatistics.Outcome.RESPONSE, ResultsWindow.FIXED + 1);
            Expect.isNull(cells[4], "no first byte");
            Expect.equal(cells[11], 31L, "headers");
            Expect.equal(cells[12], "HTTP/2", "protocol");
            Expect.equal(cells[ResultsWindow.FIXED], "example", "extra column");
        });

        Harness.test("aggregate budget rejects a declared field before reading its bytes", () -> {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (var out = new java.io.DataOutputStream(bytes)) {
                out.writeInt(9);
                out.writeBytes("OTATTACK3");
                out.writeInt(1_000_000);
            } catch (IOException e) { throw new AssertionError(e); }
            try {
                AttackFile.read(new ByteArrayInputStream(bytes.toByteArray()), 1024);
                throw new AssertionError("oversized field accepted");
            } catch (IOException e) {
                Expect.isTrue(e.getMessage() != null && e.getMessage().contains("memory budget"), "budget before EOF");
            }
        });

        Harness.test("a cell whose value does not match its column's type renders and sorts", () -> {
            // A hand-made file can declare a grep column as a tick box or a count
            // yet store text in it; the results table trusts the declared type.
            List<ResultsWindow.Result> rows = List.of(
                    new ResultsWindow.Result(0, "a", null, null, null, 0, 0, 0L, null, new Object[]{"yes", "seven", 3, 9}),
                    new ResultsWindow.Result(1, "b", null, null, null, 0, 0, 0L, null, new Object[]{true, 2, "x", 4L}));
            AttackFile.Saved s = read(write("t", List.of("flag", "count", "text", "big"),
                    new Class<?>[]{Boolean.class, Integer.class, String.class, Long.class}, rows));
            Class<?>[] k = s.extraClasses();
            javax.swing.table.DefaultTableModel model = new javax.swing.table.DefaultTableModel(new Object[]{"flag", "count", "text", "big"}, 0) {
                @Override public Class<?> getColumnClass(int c) { return k[c]; }
            };
            for (ResultsWindow.Result r : s.results()) model.addRow(r.extra());
            javax.swing.JTable table = new javax.swing.JTable(model);
            javax.swing.table.TableRowSorter<javax.swing.table.TableModel> sorter = new javax.swing.table.TableRowSorter<>(model);
            table.setRowSorter(sorter);
            for (int c = 0; c < model.getColumnCount(); c++) {
                sorter.toggleSortOrder(c);
                for (int r = 0; r < table.getRowCount(); r++) table.prepareRenderer(table.getCellRenderer(r, c), r, c);
            }
            Expect.equal(s.results().get(1).extra()[0], Boolean.TRUE, "a matching tick box is kept");
            Expect.equal(s.results().get(1).extra()[1], 2, "a matching count is kept");
            Expect.equal(s.results().get(0).extra()[2], "3", "a number in a text column reads as text");
        });

        for (int version : new int[]{1, 2}) Harness.test("old file version " + version + " preserves known times", () -> {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (var out = new java.io.DataOutputStream(bytes)) {
                out.writeInt(9);
                out.writeBytes("OTATTACK" + version);
                out.writeInt(0); // empty title
                out.writeInt(0); // no extra columns
                out.writeInt(1); // one row
                out.writeInt(2);
                out.writeInt(0); // empty payload
                out.writeBoolean(false);
                out.writeInt(-1);
                out.writeInt(-1);
                out.writeInt(200);
                out.writeInt(32);
                out.writeLong(55);
                if (version == 2) {
                    out.writeLong(1234);
                    out.writeLong(15);
                }
                out.writeInt(-1);
                out.writeInt(0);
            } catch (IOException e) { throw new AssertionError(e); }
            var row = read(bytes.toByteArray()).results().get(0);
            Expect.equal(row.millis(), 55L, "preserve completion time");
            Expect.equal(row.sentAt(), version == 1 ? 0L : 1234L, "send time");
            Expect.equal(row.firstByte(), version == 1 ? -1L : 15L, "first byte");
            Expect.equal(row.headersMillis(), -1L, "unknown headers");
        });

        Harness.test("a file that is not a saved attack is refused", () -> {
            boolean refused = false;
            try { AttackFile.read(new ByteArrayInputStream("GET / HTTP/1.1\r\n\r\n and more text".getBytes(StandardCharsets.ISO_8859_1))); }
            catch (IOException e) { refused = true; }
            Expect.isTrue(refused, "IOException");
        });

        Harness.test("a truncated file is refused, not half read", () -> {
            byte[] all = write("t", List.of(), new Class<?>[0], List.of(
                    new ResultsWindow.Result(1, "p", null, msg("GET / HTTP/1.1\r\n\r\n"), null, 0, 0, 0L, null, new Object[0])));
            byte[] cut = java.util.Arrays.copyOf(all, all.length - 9);
            boolean refused = false;
            try { AttackFile.read(new ByteArrayInputStream(cut)); } catch (IOException e) { refused = true; }
            Expect.isTrue(refused, "IOException");
        });
    }
}
