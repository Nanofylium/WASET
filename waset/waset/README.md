# WASET

Aplicativo desktop para criptografia local: cifra de bloco própria (SPN estilo
Serpent, 32 rodadas), modos CBC/CTR/GCM, MAC dedicado, KDF via PBKDF2, e
criptografia de arquivos. Interface neutra e profissional, sem dependências
externas de rede em tempo de execução.

Este projeto combina:
- **Interface original do WASET** (HTML/CSS/JS puro), com o tema egípcio/demótico
  removido — o léxico demótico foi mantido apenas como material de seed interno
  usado na derivação das S-boxes/constantes, sem aparecer na UI.
- **[pywebview](https://github.com/r0x0r/pywebview)** para rodar a interface numa
  janela desktop nativa (não abre servidor local acessível via navegador).

## Estrutura

```
waset/
├── app/                  # front-end (HTML/CSS/JS) — a UI em si
│   ├── index.html
│   ├── css/style.css
│   └── js/
│       ├── cipher-core.js   # algoritmo de criptografia
│       └── app.js           # lógica de interface
├── main.py               # ponto de entrada do app desktop (pywebview)
├── requirements.txt
├── build_windows.bat     # build local do .exe (rodar no Windows)
└── .github/workflows/build-windows.yml   # build automático do .exe via CI
```

## Rodando em modo desenvolvimento

Requer Python 3.9+.

```bash
pip install -r requirements.txt
python main.py
```

Isso abre a janela nativa do WASET carregando `app/index.html` diretamente
do disco — sem HTTP, sem localhost visível, sem navegador.

## Gerando o .exe (Windows)

**Opção 1 — build local (precisa de uma máquina Windows):**

```
build_windows.bat
```

O executável fica em `dist\WASET.exe`.

**Opção 2 — build automático via GitHub Actions (não precisa de Windows local):**

1. Suba este projeto para um repositório no GitHub.
2. O workflow `.github/workflows/build-windows.yml` já está configurado para
   rodar num runner `windows-latest`, instalar as dependências e gerar o `.exe`
   com PyInstaller a cada push na branch `main` (ou manualmente via
   "Run workflow" na aba Actions).
3. Baixe o artefato `WASET-windows-exe` gerado ao final do job.

> Por que via CI? Compilar um `.exe` real exige o toolchain do Windows
> (PyInstaller usa o Python/DLLs nativos da plataforma-alvo); não é possível
> gerar um `.exe` Windows autêntico a partir de um ambiente Linux sem Windows
> ou wine. O GitHub Actions com runner Windows resolve isso sem você precisar
> ter uma máquina Windows.

## Aviso de segurança

O algoritmo de criptografia é um projeto próprio (não é AES nem outro padrão
auditado por criptógrafos independentes). O design segue boas práticas
conhecidas (S-box lookup em tempo constante, PBKDF2 com iterações elevadas,
GCM para autenticação, comparação em tempo constante), mas **não deve ser
usado para proteger dados realmente sensíveis** em produção. Indicado para
estudo, prototipagem e uso não crítico.
