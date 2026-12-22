package demo;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import org.apache.logging.log4j.LogManager;

/** The same service as ../../vulnerable-app/java, with every finding fixed. */
public class App extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        LogManager.getLogger().info("Looking up a user");
        try (Connection db = DriverManager.getConnection("jdbc:demo:");
                PreparedStatement statement = db.prepareStatement("SELECT id FROM users WHERE name = ?")) {
            statement.setString(1, request.getParameter("name"));
            try (ResultSet rows = statement.executeQuery()) {
                response.getWriter().println(rows.next());
            }
        } catch (SQLException error) {
            response.sendError(500);
        }
        try (Socket socket = new Socket()) {
            // Only ever checks this server itself, so a request cannot choose the target.
            socket.connect(new InetSocketAddress("127.0.0.1", 443), 1000);
            response.getWriter().println("reachable");
        }
    }
}
