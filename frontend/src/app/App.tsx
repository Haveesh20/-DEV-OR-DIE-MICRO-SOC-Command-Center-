import { AppRouter } from "./router";
import { AuthProvider } from "./store";
import { ThemeProvider } from "./themeContext";

export function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <AppRouter />
      </AuthProvider>
    </ThemeProvider>
  );
}
