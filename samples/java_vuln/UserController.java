import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public class UserController {
    public ResultSet findUser(Connection conn, String username) throws Exception {
        Statement stmt = conn.createStatement();
        // Vulnerable to SQL Injection (CWE-89)
        return stmt.executeQuery("SELECT * FROM users WHERE username = '" + username + "'");
    }
}
