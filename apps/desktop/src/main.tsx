import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import TrayPopover from "./TrayPopover";
import { I18nProvider } from "./i18n";
import "./index.css";

const isTrayView = new URLSearchParams(window.location.search).get("view") === "tray";

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <I18nProvider>{isTrayView ? <TrayPopover /> : <App />}</I18nProvider>
  </React.StrictMode>
);
