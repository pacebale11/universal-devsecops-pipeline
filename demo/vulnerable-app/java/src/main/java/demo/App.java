package demo;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.apache.logging.log4j.LogManager;

/** DELIBERATELY VULNERABLE. Never deploy it. */
public class App extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        LogManager.getLogger().info("Looking up {}", name);
        try (Connection db = DriverManager.getConnection("jdbc:demo:");
                Statement statement = db.createStatement();
                ResultSet rows = statement.executeQuery("SELECT id FROM users WHERE name = '" + name + "'")) {
            response.getWriter().println(rows.next());
        } catch (SQLException error) {
            response.sendError(500);
        }
        String host = request.getParameter("host");
        Runtime.getRuntime().exec(new String[] {"sh", "-c", "ping -c 1 " + host});
    }
}
