alter table public.profiles
  add column if not exists rules_seen boolean not null default false;

with
base_rules(rule, ordinal) as (
  values
    ('Respeita os horários e as regras de utilização das instalações.', 1),
    ('Devolve os equipamentos ao respetivo lugar depois de os utilizares.', 2),
    ('Utiliza roupa e calçado adequados à prática desportiva.', 3),
    ('Informa a equipa sobre qualquer situação que possa comprometer a tua segurança.', 4),
    ('Os agendamentos e cancelamentos estão sujeitos à disponibilidade e às regras do ginásio.', 5),
    ('Os planos, preços e condições devem ser confirmados junto da receção.', 6),
    ('Agendamentos — Os pedidos dependem das vagas e só ficam confirmados quando o estado indicar «Confirmado». Consulta o estado no painel e contacta o ginásio se não puderes comparecer.', 7),
    ('Conversas — Usa as mensagens para comunicar com colegas de forma respeitosa. Evita partilhar palavras-passe, dados bancários ou outra informação pessoal sensível.', 8),
    ('Progresso — Regista e acompanha a tua própria evolução na área de progresso. Os teus dados só são partilhados com colegas se ativares essa opção, que podes desativar quando quiseres.', 9),
    ('Suporte — Envia dúvidas, reclamações ou pedidos através do suporte; a equipa pode responder na área de mensagens e por notificação. Nunca envies palavras-passe ou dados de pagamento.', 10),
    ('Notificações — Consulta as notificações para veres respostas e atualizações. Confirma também o estado atualizado no respetivo agendamento ou pedido.', 11),
    ('Conta bloqueada — Se um administrador bloquear a conta, o motivo será apresentado no painel. Agendamentos, conversas e outras funções ficam indisponíveis, mas o contacto com o suporte continua permitido.', 12)
),
new_rules(rule, ordinal) as (
  select rule, ordinal
  from base_rules
  where ordinal > 6
)
insert into public.gym_content as current_content (id, data)
values (
  1,
  jsonb_build_object(
    'policies',
    (select jsonb_agg(to_jsonb(rule) order by ordinal) from base_rules)
  )
)
on conflict (id) do update
set data = jsonb_set(
  coalesce(current_content.data, '{}'::jsonb),
  '{policies}',
  case
    when jsonb_typeof(current_content.data -> 'policies') = 'array' then
      current_content.data -> 'policies'
      || coalesce((
        select jsonb_agg(to_jsonb(rule) order by ordinal)
        from new_rules
        where not ((current_content.data -> 'policies') ? rule)
      ), '[]'::jsonb)
    else excluded.data -> 'policies'
  end,
  true
);
