# Painel de Contas (Python + Flask + SQLite)

Painel web protegido por senha para gerenciar contas no formato `login;senha;2fa`, com dados salvos em banco **SQLite** na VPS para que várias pessoas acessem e vejam as mesmas informações.

## Rodar na VPS Linux (Ubuntu/Debian)

```bash
# 1. Instalar Python e venv
sudo apt update && sudo apt install -y python3 python3-venv python3-pip

# 2. Entrar na pasta do projeto e criar ambiente virtual
cd /var/www/painel-contas-vps
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 3. Subir com Gunicorn (porta 5000)
gunicorn -w 2 -b 0.0.0.0:5000 app:app
```

O banco de dados será criado automaticamente em `data/contas.db` e a chave de sessão em `data/.secret_key`.

## Manter rodando em segundo plano (systemd)

Crie `/etc/systemd/system/painel-contas.service`:

```ini
[Unit]
Description=Painel de Contas (Flask)
After=network.target

[Service]
User=root
WorkingDirectory=/var/www/painel-contas-vps
ExecStart=/var/www/painel-contas-vps/venv/bin/gunicorn -w 2 -b 127.0.0.1:5000 app:app
Restart=always

[Install]
WantedBy=multi-user.target
```

Ative com:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now painel-contas
```

Depois, aponte o **Nginx** ou **Caddy** para `http://127.0.0.1:5000` com HTTPS.
