import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App.tsx";
import "./index.css";
import "./theme/tokens.css";
import "./theme/cosmic.css";
import { MotionConfig } from "framer-motion";
import { spring } from "./ui";
import { androidWebView } from "./motion/primitives";

if (androidWebView) document.documentElement.classList.add("android-webview");

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <MotionConfig reducedMotion="user" transition={spring}>
      <App />
    </MotionConfig>
  </React.StrictMode>,
);
