import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import TrayPopover from "./TrayPopover";
import "./index.css";

const isTrayView = new URLSearchParams(window.location.search).get("view") === "tray";

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>{isTrayView ? <TrayPopover /> : <App />}</React.StrictMode>
);
