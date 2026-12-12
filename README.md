# Pulso Fitness

Plataforma de gestão de ginásio com frontend HTML/CSS/JavaScript, backend Node.js e Supabase (Auth + PostgreSQL).

## Configuração do Supabase

1. Cria um projeto no [Supabase](https://supabase.com/).
2. No SQL Editor do projeto, executa `supabase/schema.sql`, `supabase/rules-modal-migration.sql`, `supabase/conversations-migration.sql` e `supabase/realtime-migration.sql`. A migração de conversas cria a tabela e as permissões necessárias; a migração Realtime ativa eventos para perfis, registos e conversas. `profiles.rules_seen` inicia em `false` e passa a `true` quando o cliente confirma que leu as regras.
3. Copia `.env.example` para `.env` e preenche as credenciais do projeto:
   - `SUPABASE_URL`
   - `SUPABASE_ANON_KEY`
   - `SUPABASE_SERVICE_ROLE_KEY` — manter apenas no servidor; nunca usar no frontend.
4. No Supabase Auth, configura os URLs de redirecionamento para o endereço onde a plataforma será servida. Se a confirmação de email estiver ativa, o utilizador terá de confirmar o endereço antes de entrar.
5. Instala as dependências e inicia a aplicação:

   ```sh
   npm install
   npm start
   ```

6. Abre `http://localhost:3000`.

## Publicar no Vercel

1. Envia o repositório para o GitHub e importa-o no Vercel, mantendo a raiz do projeto como diretório raiz. O `server.js` na raiz exporta a aplicação Express para o runtime do Vercel; o frontend está em `public/` e é servido como conteúdo estático.
2. Em **Project Settings → Environment Variables**, configura `SUPABASE_URL`, `SUPABASE_ANON_KEY` e `SUPABASE_SERVICE_ROLE_KEY` para os ambientes necessários. A chave `SERVICE_ROLE` deve permanecer apenas no servidor. Depois de as configurar, faz um novo deploy.
3. Executa no SQL Editor do Supabase as migrações listadas na secção de configuração acima. O deploy do código não executa migrações na base de dados.

Não é necessário um comando de build para este frontend. A API usa o mesmo domínio através dos caminhos `/api/*`; não alteres esses caminhos para localhost em produção.

Para ativar a administração inicial: regista a conta do responsável e, após verificar a identidade, altera a coluna `role` dessa conta em `public.profiles` para `superadmin` usando o SQL Editor do Supabase. Depois, o Super Admin poderá criar contas `admin` pelo painel; essas contas são criadas pelo backend e recebem a função no servidor.

## Dados e autenticação

- As mensagens de erro, aviso e validação da aplicação são apresentadas em português; textos livres escritos por clientes ou administradores mantêm o idioma em que foram introduzidos.
- Contas, palavras-passe e sessões são geridas pelo Supabase Auth.
- O refresh token e um identificador não secreto da sessão ficam no `localStorage` para permitir reautenticação após fechar e reabrir o navegador; o access token fica apenas no `sessionStorage`. Ao carregar a aplicação e quando o access token expira, a sessão é validada/renovada pelo backend. Logout e sessões revogadas removem os dados locais; o logout também revoga a sessão no Supabase.
- Como o refresh token no `localStorage` é acessível a JavaScript, a aplicação deve prevenir vulnerabilidades XSS; para produção com requisitos de segurança mais rigorosos, prefira um cookie `HttpOnly`.
- Perfis e funções são guardados em `public.profiles`.
- Conteúdo partilhado do ginásio é sincronizado em `public.gym_content`.
- Agendamentos, progresso, mensagens, reclamações e notificações ficam em `public.member_records`, isolados por utilizador. Os administradores consultam os registos através de endpoints que verificam a função no servidor.
- Conversas privadas entre clientes ficam em `public.direct_messages`; a área do cliente permite procurar colegas pelo nome e enviar mensagens.
- O progresso dos colegas só fica visível quando cada cliente ativa a partilha na sua área de progresso; peso, altura e observações são incluídos.
- Administradores podem bloquear clientes com um motivo obrigatório; clientes bloqueados podem contactar o suporte, mas não podem usar agendamentos nem outras funções de cliente.
- Com Supabase configurado, bloqueios/desbloqueios, alterações de agendamentos, mensagens de suporte, notificações e conversas são atualizados em tempo real nas sessões abertas. O estado de bloqueio também é revalidado periodicamente como salvaguarda; o modo demonstrativo local não sincroniza entre dispositivos.
- O frontend mantém uma cópia local para cache e continua a oferecer o modo demonstrativo quando não encontra o backend. Nesse modo offline, os dados ficam apenas no navegador e as contas de demonstração são apenas para testes.

Os uploads de imagem existentes são guardados como dados no conteúdo JSON. Para evitar exceder os limites do Vercel, o conteúdo sincronizado tem um limite de 3,5 MB; para uma biblioteca maior, migra as imagens para Supabase Storage.
