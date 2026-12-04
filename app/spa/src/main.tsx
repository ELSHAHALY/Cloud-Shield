import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { loadAuthBackend } from "./auth/backend";
import "./index.css";

const root = document.getElementById("root")!;
loadAuthBackend()
  .then((backend) => {
    createRoot(root).render(
      <StrictMode>
        <App backend={backend} />
      </StrictMode>,
    );
  })
  .catch(() => {
    // e.g. a stale chunk after a redeploy: say so instead of a blank page.
    root.textContent = "CloudShield failed to load. Reload the page.";
  });
