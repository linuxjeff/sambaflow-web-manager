# Empacotamento Debian (.deb) e Pipeline GitHub Actions

O SambaGuard distribui um pacote Debian oficial (`sambaguard-web_<versao>_all.deb`) projetado para instalação direta via `apt-get install ./sambaguard-web_*.deb` em **Debian 13 (Trixie)** e **Ubuntu 26.04 LTS (Resolute)**.

## Dependências Declaradas (`packaging/debian/control.in`)

- `samba (>= 2:4.19)` e `samba-common-bin` — daemons `smbd`/`nmbd`, `testparm`, `pdbedit`, `smbpasswd`.
- `acl` — aplicação de ACLs granulares (`setfacl`) para que o serviço `sambaguard` edite `/etc/samba/smb.conf` sem executar como `root`.
- `nodejs (>= 20.0.0)` — runtime suportado nativamente pelos repositórios oficiais do Debian 13 e Ubuntu 26.04.
- `systemd`, `adduser`, `openssl`, `sudo` — gerenciamento de unidade, conta dedicada, geração criptográfica de `SESSION_SECRET` e elevação restrita.

## Automação Pós-Instalação (`packaging/debian/postinst`)

Ao instalar o `.deb`, o script `postinst` executa automaticamente:

1. Cria o usuário de sistema `sambaguard` (sem shell de login) e o associa aos grupos `sambashare` e `adm`.
2. Provisiona `/var/lib/sambaguard` (`0750`), `/etc/sambaguard` (`0750`) e `/srv/samba` (`2775`).
3. Cria backup preservado `/etc/samba/smb.conf.pre-sambaguard.bak` e aplica ACLs `setfacl` em `/etc/samba` e `/var/log/samba`.
4. Gera um `SESSION_SECRET` único de 256 bits (`openssl rand -hex 32`) em `/etc/sambaguard/sambaguard.env` (`0600`), preservado em upgrades via `conffiles`.
5. Valida `/etc/sudoers.d/sambaguard` com `visudo -cf`.
6. Executa `systemctl daemon-reload`, habilita e inicia `smbd.service`, `nmbd.service` e `sambaguard-web.service`.
7. Caso `ufw` esteja ativo no servidor, libera automaticamente o perfil `Samba` e a porta `3000/tcp`.

## Workflow GitHub Actions (`.github/workflows/build-deb.yml`)

O pipeline executa 4 estágios:

1. **`build-deb`**: valida TypeScript (`npm run lint`), compila bundle de produção e gera o `.deb` + `.sha256` via `scripts/build-deb.sh`.
2. **`verify-debian-13`**: instala o `.deb` em um container limpo `debian:13` via `apt-get install`, validando resolução de dependências, `postinst`, usuário `sambaguard`, `SESSION_SECRET` e `smbd -V`.
3. **`verify-ubuntu-2604`**: executa a mesma verificação de ponta a ponta em um container `ubuntu:26.04`.
4. **`publish-release`**: ao publicar uma tag semântica (`git tag v1.0.0 && git push --tags`), anexa o `.deb` e o `.sha256` automaticamente na Release do GitHub.
