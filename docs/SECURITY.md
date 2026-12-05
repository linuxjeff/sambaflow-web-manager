# Modelo de Segurança — SambaGuard

## Autenticação e Sessões

- **Senhas com `scrypt`**: todas as senhas de operadores do painel são derivadas no servidor com `crypto.scryptSync` (salt aleatório de 16 bytes, 64 bytes de saída) e comparadas com `crypto.timingSafeEqual`.
- **Bootstrap Seguro**: no primeiro acesso sem contas cadastradas e sem `ADMIN_PASSWORD` configurado, o endpoint `/api/auth/setup` permite criar o Super Administrador inicial uma única vez, bloqueando-se permanentemente após o registro.
- **Tokens em Memória**: a sessão utiliza tokens Bearer assinados com HMAC-SHA256 (`Authorization: Bearer <token>`), mantidos exclusivamente em memória React (nunca gravados em `localStorage`/`sessionStorage`) e revogados no servidor em logout, desativação de conta ou troca de senha.
- **WebSocket Autenticado**: `/ws/logs` exige autenticação no primeiro frame JSON dentro de 5 segundos e verifica a permissão `logs:read`, evitando exposição de tokens em query strings de URL.
- **Política de Senhas e Expiração**: senhas exigem no mínimo 8 caracteres com letra maiúscula, minúscula, número, caractere especial, sem espaços e sem conter o nome de usuário (validação obrigatória no servidor). Novos usuários (painel e Samba) têm troca obrigatória no primeiro acesso e vida útil padrão de 30 dias, configurável individualmente pelo administrador (`0` para sem expiração). Contas pendentes de troca ou expiradas ficam bloqueadas no servidor (`403 PASSWORD_CHANGE_REQUIRED`) em todas as rotas de API e WebSocket até concluírem `/api/auth/change-password`.

## Proteção de Sistema Linux

- **Prevenção de Command Injection**: todos os comandos Linux (`testparm`, `systemctl`, `chmod`, `chown`, `smbd`) são invocados com `execFile` e listas fixas de argumentos validados, nunca via shell interpolado.
- **Confinamento de Diretórios**: qualquer caminho recebido nas rotas `/api/directories` e `/api/shares` passa por `path.resolve` + `fs.realpathSync` + checagem de fronteira com `path.sep`, bloqueando path traversal (`..`) e symlinks fora de `SAMBA_SHARE_ROOTS`.
- **Privilégio Mínimo**: em produção `.deb`, o serviço roda como usuário dedicado `sambaguard` (não-root), com diretivas de hardening `systemd` e política `sudoers` restrita aos binários exatos de controle do Samba.
