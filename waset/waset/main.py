"""
WASET — aplicativo desktop
Empacota a interface (app/index.html) numa janela nativa via pywebview.
Não abre servidor HTTP acessível externamente: o pywebview carrega os
arquivos locais diretamente no motor de webview do sistema operacional
(WebView2 no Windows, WebKitGTK no Linux, WKWebView no macOS).
"""

import os
import sys
import webview


def resource_path(relative_path: str) -> str:
    """Resolve caminho de recurso tanto em modo dev quanto empacotado (PyInstaller)."""
    if hasattr(sys, "_MEIPASS"):
        base_path = sys._MEIPASS  # pasta temporária criada pelo PyInstaller
    else:
        base_path = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_path, relative_path)


def main():
    entry_file = resource_path(os.path.join("app", "index.html"))

    window = webview.create_window(
        title="WASET",
        url=entry_file,
        width=1080,
        height=800,
        min_size=(720, 560),
        background_color="#14161a",
        text_select=True,
    )

    # Debug=False em produção; troque para True se quiser o devtools do webview.
    webview.start(debug=False)


if __name__ == "__main__":
    main()
