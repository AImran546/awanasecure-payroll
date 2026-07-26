import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";

import App from "./App";
import { AuthProvider } from "./state/AuthContext";
import { DraftProvider } from "./state/DraftContext";
import "./styles.css";

const container = document.getElementById("root");
if (container === null) {
  throw new Error("#root is missing from index.html");
}

createRoot(container).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <DraftProvider>
          <App />
        </DraftProvider>
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>,
);
