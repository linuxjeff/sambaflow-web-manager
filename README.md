# SambaGuard — Gerenciador Web Modular para Samba

Interface web moderna, segura e modular para administração de servidores **Samba (SMB3)** em **Debian 13 (Trixie)** e **Ubuntu 26.04 LTS (Resolute)**, com controle de acesso baseado em perfis administrativos e grupos (RBAC), gerenciamento de diretórios/permissões POSIX, monitoramento de logs em tempo real via WebSocket e empacotamento `.deb` automatizado via GitHub Actions.

---

## Principais Recursos

- **Compartilhamentos Samba (`smb.conf`)**: criação, edição, habilitação/desabilitação, edição da seção `[global]`, auditoria VFS (`full_audit`, `acl_xattr`, `recycle`), validação com `testparm -s` e gravação atômica.
- **Diretórios e Permissões POSIX**: navegador de pastas confinado à raiz configurada (`/srv/samba`), criação de subdiretórios, editor visual de bits `rwx` + `SetGID` (`chmod`/`chown`) e atalho direto para compartilhar pastas.
- **Usuários Samba, Grupos POSIX e Matriz de Acesso**: provisionamento de contas e grupos Samba, bloqueio/redefinição de senha e matriz interativa por compartilhamento (`valid users`, `read list`, `write list`, `admin users`).
- **Monitoramento de Logs em Tempo Real**: streaming autenticado via WebSocket (`/ws/logs`) com filtros por origem (`smbd`, `nmbd`, `audit`, `systemd`, `panel`), severidade, busca instantânea, pausa com buffer e exportação `.log`.
- **Autenticação e RBAC Personalizável**: acesso com usuário e senha (`scrypt`), bootstrap seguro do primeiro Super Administrador, criação de **Perfis Administrativos** e **Grupos de Permissão** com soma de privilégios granulares (12 chaves de permissão).
- **Empacotamento `.deb` + GitHub Actions**: build reproduzível de `sambaguard-web_<versao>_all.deb` com resolução automática de dependências APT, configuração `postinst` (usuário de sistema, ACLs mínimas, segredo de sessão, `systemd` e `smbd`/`nmbd`) e validação automatizada em containers **Debian 13** e **Ubuntu 26.04**.

---

## Instalação em Produção (Debian 13 / Ubuntu 26.04)

Baixe o pacote `.deb` gerado na aba **Releases** ou **Actions** do GitHub e instale via `apt` para resolver automaticamente todas as dependências:

```bash
sudo apt-get update
sudo apt-get install -y ./sambaguard-web_1.0.0_all.deb
```

Após a instalação, o script `postinst` configura automaticamente os serviços:

```bash
systemctl status smbd nmbd sambaguard-web
```

Acesse `http://<IP-DO-SERVIDOR>:3000` e conclua a tela de **Configuração Inicial do Administrador** para definir o primeiro usuário `Super Administrador`.

---

## Desenvolvimento Local

```bash
npm install
npm run dev
```

O servidor Express + Vite sobe na porta `3000`. Quando executado fora de um host com `/etc/samba/smb.conf` gravável, o SambaGuard opera automaticamente em modo `sandbox`, gravando `smb.conf`, diretórios reais e arquivos de log dentro de `./data/samba/`.

### Comandos úteis

| Comando | Descrição |
| --- | --- |
| `npm run dev` | Inicia servidor Express + WebSocket + Vite em desenvolvimento (porta 3000) |
| `npm run lint` | Executa verificação estrita de tipos TypeScript (`tsc --noEmit`) |
| `npm run build` | Compila bundle estático do frontend React em `dist/` |
| `npm run build:prod` | Compila frontend + bundle Node ESM do servidor (`dist/server.mjs`) |
| `npm run build:deb` | Gera o pacote `dist-deb/sambaguard-web_<versao>_all.deb` e checksum `.sha256` |

---

## Documentação Adicional

- [Arquitetura Modular](docs/ARCHITECTURE.md)
- [Empacotamento Debian (.deb) e GitHub Actions](docs/DEBIAN_PACKAGING.md)
- [Modelo de Segurança e RBAC](docs/SECURITY.md)
