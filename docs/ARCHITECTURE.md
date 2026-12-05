# Arquitetura Modular — SambaGuard

O SambaGuard adota uma arquitetura em camadas com separação explícita entre tipos compartilhados, núcleo backend Express/WebSocket, adaptador Linux/Samba, interface React e infraestrutura de empacotamento Debian.

## Estrutura de Diretórios

```text
├── server.ts                         # Ponto de entrada HTTP + Express + WebSocket + Vite/static
├── src/
│   ├── shared/
│   │   └── types.ts                  # Contratos TypeScript e catálogo de 12 permissões RBAC
│   ├── server/
│   │   ├── config.ts                 # Detecção de modo (system vs sandbox) e variáveis de ambiente
│   │   ├── db/
│   │   │   └── store.ts              # Persistência atômica (tmp + rename, modo 0600)
│   │   ├── auth/
│   │   │   ├── password.ts           # Hash scrypt com salt aleatório e timingSafeEqual
│   │   │   ├── rbac.ts               # Cálculo de permissões efetivas (Perfil ∪ Grupos)
│   │   │   └── session.ts            # Tokens Bearer HMAC-SHA256 + middlewares Express
│   │   ├── samba/
│   │   │   ├── smbConfParser.ts      # Validador, serializador e gravador atômico de smb.conf
│   │   │   ├── directoryManager.ts   # Navegação confinada, mkdir e chmod/chown POSIX
│   │   │   ├── logWatcher.ts         # Motor JSONL + tailing fs.watch de log.smbd/log.nmbd
│   │   │   └── systemAdapter.ts      # Interface segura via execFile (testparm, systemctl, smbd)
│   │   ├── ws/
│   │   │   └── logSocket.ts          # Servidor WebSocket /ws/logs com autenticação em frame inicial
│   │   └── routes/                   # Roteadores Express isolados por domínio
│   └── client/
│       ├── context/AuthContext.tsx   # Sessão em memória (sem localStorage) + hasPermission()
│       ├── services/api.ts           # Cliente HTTP tipado + hook useLiveLogStream
│       └── components/               # Módulos de UI por domínio (shares, directories, users, logs, rbac)
├── packaging/                        # Arquivos Debian (.deb), systemd e sudoers
├── scripts/build-deb.sh              # Gerador reproduzível do pacote .deb
└── .github/workflows/build-deb.yml   # Pipeline CI/CD com validação em Debian 13 e Ubuntu 26.04
```

## Decisões Arquiteturais

1. **Zero módulos C++ nativos (`Architecture: all`)**: toda criptografia (`node:crypto`), manipulação de arquivos (`node:fs`) e integração Linux (`node:child_process.execFile`) utiliza APIs nativas do Node.js 20/22+, eliminando quebras de ABI entre Debian 13 e Ubuntu 26.04 e suportando `amd64` e `arm64` no mesmo `.deb`.
2. **Modelo RBAC Híbrido (Perfil + Grupos)**: cada operador recebe um **Perfil Administrativo** base (ex.: `Operador Samba`) e zero ou mais **Grupos de Permissão** adicionais (ex.: `Infraestrutura Linux`). As permissões efetivas resultam da união desses conjuntos e são verificadas tanto no backend (`requirePermission`) quanto na navegação da interface.
3. **Stream Real de Logs**: eventos gerados pela interface são persistidos em JSONL e emitidos via `EventEmitter` para o servidor `ws`; em hosts Linux nativos, `fs.watch` também acompanha incrementos em `/var/log/samba/log.smbd` e `/var/log/samba/log.nmbd`.
