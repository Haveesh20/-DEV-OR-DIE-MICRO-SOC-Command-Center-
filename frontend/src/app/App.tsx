import { AppRouter } from "./router";
import { AuthProvider } from "./store";

export function App() {
  return (
    <AuthProvider>
      <AppRouter />
    </AuthProvider>
  );
}
