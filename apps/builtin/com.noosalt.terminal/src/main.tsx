import { render } from "solid-js/web";
import "@xterm/xterm/css/xterm.css";
import { App } from "./App";
import "./styles.css";

const root = document.getElementById("app");
if (root) {
  render(() => <App />, root);
}
