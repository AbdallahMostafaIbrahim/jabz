import "./lib/intl-guard";
import React from "react";
import ReactDOM from "react-dom/client";
import "uplot/dist/uPlot.min.css";
import "./styles.css";
import { App } from "./App";
import { startLive } from "./lib/store";
import { api } from "./lib/api";

void api
  .themeOverride()
  .then((t) => {
    if (t) document.documentElement.dataset.theme = t;
  })
  .catch(() => undefined);

void startLive();

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
