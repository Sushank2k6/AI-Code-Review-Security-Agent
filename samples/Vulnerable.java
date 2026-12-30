import java.sql.*;
public class Vulnerable {
    String password = "admin123";
    void find(Statement st, String name) throws SQLException {
        st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
