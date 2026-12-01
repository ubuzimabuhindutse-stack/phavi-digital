-- =====================================================================
-- PHAVI Digital — transferts Dubaï → Bujumbura
-- Schéma complet (même fonctionnement que Pax International).
-- Rôles : ADMIN, BUJA (validation Bujumbura), AGENT (Dubaï), KENYA (achat KES).
-- Le premier compte créé devient administrateur ; les suivants attendent
-- la validation d'un admin.
-- =====================================================================

-- ---------- Profiles ----------
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  nom text not null,
  email text,
  role text not null default 'AGENT' check (role in ('ADMIN','BUJA','AGENT','KENYA')),
  pays text default 'Dubaï',
  statut text not null default 'en_attente' check (statut in ('en_attente','actif','inactif')),
  can_edit boolean not null default false
);

create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid() and statut = 'actif'
$$;
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.my_role() = 'ADMIN', false)
$$;
create or replace function public.is_staff() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.my_role() in ('ADMIN','BUJA'), false)
$$;
create or replace function public.is_active_agent() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.my_role() = 'AGENT', false)
$$;
create or replace function public.is_kenya() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.my_role() = 'KENYA', false)
$$;

-- New sign-ups: the very first account becomes the admin; everyone else is a Dubai agent waiting for approval
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare first_admin boolean := not exists (select 1 from public.profiles where role = 'ADMIN');
begin
  insert into public.profiles (id, nom, email, role, pays, statut, can_edit)
  values (new.id,
          coalesce(nullif(trim(new.raw_user_meta_data->>'nom'),''), split_part(new.email,'@',1)),
          new.email,
          case when first_admin then 'ADMIN' else 'AGENT' end,
          case when first_admin then 'Burundi' else 'Dubaï' end,
          case when first_admin then 'actif' else 'en_attente' end,
          first_admin);
  return new;
end $$;
revoke execute on function public.handle_new_user() from anon, authenticated, public;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

alter table public.profiles enable row level security;
create policy profiles_select on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_staff());
create policy profiles_update_admin on public.profiles for update to authenticated
  using (public.is_admin()) with check (public.is_admin());
create policy profiles_delete_admin on public.profiles for delete to authenticated
  using (public.is_admin() and id <> auth.uid());

-- ---------- Agent earnings paid out ----------
create table public.paiements_agents (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  date date not null default current_date,
  agent_id uuid not null references public.profiles(id) on delete restrict,
  agent_nom text not null,
  montant_aed numeric(14,2) not null,
  nb_transactions int not null default 0,
  paye_par text,
  note text
);
alter table public.paiements_agents enable row level security;
create policy pa_select on public.paiements_agents for select to authenticated
  using (public.is_staff() or (public.is_active_agent() and agent_id = auth.uid()));
create policy pa_delete on public.paiements_agents for delete to authenticated
  using (public.is_admin());

-- ---------- Bujumbura accounts (banks, mobile money, cash) ----------
create table public.comptes (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  nom text not null unique,
  type text not null default 'Banque',
  solde_depart numeric(18,0) not null default 0,
  actif boolean not null default true
);
alter table public.comptes enable row level security;
create policy comptes_all on public.comptes for all to authenticated
  using (public.is_staff()) with check (public.is_staff());

-- ---------- Versements: money sent by an agent to Bujumbura ----------
create table public.versements (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  date date not null default current_date,
  agent_id uuid not null references public.profiles(id) on delete restrict,
  agent_nom text not null,
  montant_aed numeric(14,2) not null check (montant_aed > 0),
  moyen text,
  note text,
  statut text not null default 'ENVOYE' check (statut in ('ENVOYE','KENYA','RECU')),
  confirme_par text,
  confirme_le timestamptz,
  methode_envoi text,
  frais_envoi_aed numeric(14,2) not null default 0 check (frais_envoi_aed >= 0),
  taux_vente numeric(14,2) check (taux_vente is null or taux_vente > 0),
  taux_aed_usd numeric(10,4) not null default 3.66,
  recu_montant numeric(16,2) check (recu_montant is null or recu_montant > 0),
  recu_devise text,
  kenya_aed numeric(14,2),
  kenya_kes numeric(16,2),
  kenya_taux numeric(14,4),
  kenya_bif numeric(18,0),
  kenya_par text,
  kenya_le timestamptz,
  kenya_bif_recu numeric(18,0)
);
create index versements_agent_idx on public.versements (agent_id);
alter table public.versements enable row level security;
create policy vs_select on public.versements for select to authenticated
  using (
    public.is_staff()
    or (public.is_active_agent() and agent_id = auth.uid())
    or (public.is_kenya() and coalesce(methode_envoi, moyen, '') ilike 'M-Pesa%')
  );
create policy vs_insert on public.versements for insert to authenticated
  with check ((public.is_active_agent() and agent_id = auth.uid() and statut = 'ENVOYE') or public.is_admin());
create policy vs_update_staff on public.versements for update to authenticated
  using (public.is_staff()) with check (public.is_staff());
create policy vs_delete on public.versements for delete to authenticated
  using (public.is_admin() or (public.is_active_agent() and agent_id = auth.uid() and statut = 'ENVOYE'));

create or replace function public.guard_vs_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then
    if new.montant_aed is distinct from old.montant_aed or new.agent_id is distinct from old.agent_id then
      raise exception 'Seul un admin peut modifier un montant';
    end if;
  end if;
  return new;
end $$;
create trigger guard_vs_update before update on public.versements
  for each row execute function public.guard_vs_update();

-- ---------- Transactions (Dubaï): AED -> USD (÷ AED/USD) -> BIF (× USD/BIF) ----------
create table public.transactions (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  date date not null default current_date,
  agent_id uuid not null references public.profiles(id) on delete restrict,
  agent_nom text not null,
  client text not null,
  client_tel text,
  beneficiaire text not null,
  beneficiaire_tel text,
  mode_reception text,
  montant_aed numeric(14,2) not null check (montant_aed > 0),
  frais_aed numeric(14,2) not null default 0 check (frais_aed >= 0),
  taux_aed_usd numeric(10,4) not null default 3.66 check (taux_aed_usd > 0),
  taux_usd_bif numeric(14,2) not null check (taux_usd_bif > 0),
  montant_usd numeric(14,2) generated always as (round(montant_aed / taux_aed_usd, 2)) stored,
  montant_bif numeric(18,0) not null check (montant_bif > 0),
  statut text not null default 'EN_ATTENTE' check (statut in ('EN_ATTENTE','PAYEE','ANNULEE')),
  valide_par text,
  valide_le timestamptz,
  note text,
  methode_envoi text,
  frais_envoi_aed numeric(14,2) not null default 0 check (frais_envoi_aed >= 0),
  versement_id uuid references public.versements(id) on delete set null,
  gain_paiement_id uuid references public.paiements_agents(id) on delete set null,
  paye_depuis uuid references public.comptes(id) on delete set null,
  frais_paiement_bif numeric(16,0) not null default 0 check (frais_paiement_bif >= 0)
);
create index transactions_agent_idx on public.transactions (agent_id);
create index transactions_statut_idx on public.transactions (statut);
create index transactions_versement_idx on public.transactions (versement_id);
create index transactions_gain_idx on public.transactions (gain_paiement_id);
alter table public.transactions enable row level security;
create policy tx_select on public.transactions for select to authenticated
  using (public.is_staff() or (public.is_active_agent() and agent_id = auth.uid()));
create policy tx_insert on public.transactions for insert to authenticated
  with check ((public.is_active_agent() or public.is_admin()) and agent_id = auth.uid() and statut = 'EN_ATTENTE');
create policy tx_update_staff on public.transactions for update to authenticated
  using (public.is_staff()) with check (public.is_staff());
create policy tx_delete on public.transactions for delete to authenticated
  using (public.is_admin() or (public.is_active_agent() and agent_id = auth.uid() and statut = 'EN_ATTENTE'));

-- Only admins may change amounts, names, fees or the gain payment link
-- (the send function may split transfer fees through the phavi.split_fee setting).
create or replace function public.guard_tx_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then
    if new.montant_aed is distinct from old.montant_aed or new.frais_aed is distinct from old.frais_aed
       or new.taux_aed_usd is distinct from old.taux_aed_usd or new.taux_usd_bif is distinct from old.taux_usd_bif
       or new.montant_bif is distinct from old.montant_bif or new.agent_id is distinct from old.agent_id
       or new.client is distinct from old.client or new.beneficiaire is distinct from old.beneficiaire
       or new.beneficiaire_tel is distinct from old.beneficiaire_tel
       or new.gain_paiement_id is distinct from old.gain_paiement_id
       or ((new.frais_envoi_aed is distinct from old.frais_envoi_aed or new.methode_envoi is distinct from old.methode_envoi)
           and coalesce(current_setting('phavi.split_fee', true), '') <> 'on') then
      raise exception 'Seul un admin peut modifier les montants ou les noms';
    end if;
  end if;
  return new;
end $$;
create trigger guard_tx_update before update on public.transactions
  for each row execute function public.guard_tx_update();

-- ---------- Sales in Bujumbura (USDT, KES… sold for BIF) ----------
create table public.ventes (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  date date not null default current_date,
  versement_id uuid not null references public.versements(id) on delete cascade,
  devise text not null,
  quantite numeric(16,2) not null check (quantite > 0),
  taux numeric(14,4) not null check (taux > 0),
  mode_reception text,
  frais_bif numeric(16,0) not null default 0 check (frais_bif >= 0),
  montant_bif numeric(18,0) generated always as (round(quantite * taux, 0)) stored,
  net_bif numeric(18,0) generated always as (round(quantite * taux, 0) - frais_bif) stored,
  note text,
  saisi_par text,
  compte_id uuid references public.comptes(id) on delete set null
);
create index ventes_versement_idx on public.ventes (versement_id);
alter table public.ventes enable row level security;
create policy ventes_select on public.ventes for select to authenticated using (public.is_staff());
create policy ventes_insert on public.ventes for insert to authenticated with check (public.is_staff());
create policy ventes_update on public.ventes for update to authenticated using (public.is_staff()) with check (public.is_staff());
create policy ventes_delete on public.ventes for delete to authenticated using (public.is_staff());

create or replace function public.guard_ventes() returns trigger
language plpgsql security definer set search_path = public as $$
declare recu numeric; deja numeric;
begin
  select recu_montant into recu from public.versements where id = new.versement_id;
  if recu is null then raise exception 'Confirmez d''abord la réception de cet envoi'; end if;
  select coalesce(sum(quantite),0) into deja from public.ventes
   where versement_id = new.versement_id and id <> new.id;
  if deja + new.quantite > recu then
    raise exception 'Quantité trop élevée : il reste % à vendre sur cet envoi', recu - deja;
  end if;
  return new;
end $$;
create trigger guard_ventes before insert or update on public.ventes
  for each row execute function public.guard_ventes();

-- ---------- Movements between Bujumbura accounts ----------
create table public.mouvements (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  date date not null default current_date,
  type text not null check (type in ('TRANSFERT','ENTREE','SORTIE')),
  compte_de uuid references public.comptes(id) on delete cascade,
  compte_vers uuid references public.comptes(id) on delete cascade,
  montant numeric(18,0) not null check (montant > 0),
  frais numeric(18,0) not null default 0 check (frais >= 0),
  note text,
  saisi_par text,
  check (
    (type = 'TRANSFERT' and compte_de is not null and compte_vers is not null and compte_de <> compte_vers)
    or (type = 'ENTREE' and compte_vers is not null)
    or (type = 'SORTIE' and compte_de is not null)
  )
);
alter table public.mouvements enable row level security;
create policy mouvements_all on public.mouvements for all to authenticated
  using (public.is_staff()) with check (public.is_staff());

-- ---------- Running account with the Kenya shilling buyer ----------
create table public.caleb_mouvements (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  date date not null default current_date,
  type text not null check (type in ('NAOMIE','BENEF','AJUST')),
  montant numeric(18,0) not null check (montant <> 0),
  montant_recu numeric(18,0),
  statut text not null default 'OK' check (statut in ('ATTENTE','OK')),
  beneficiaire text,
  beneficiaire_tel text,
  transaction_id uuid references public.transactions(id) on delete set null,
  note text,
  saisi_par text,
  confirme_par text,
  confirme_le timestamptz
);
create index caleb_mv_tx_idx on public.caleb_mouvements (transaction_id);
alter table public.caleb_mouvements enable row level security;
create policy cm_select on public.caleb_mouvements for select to authenticated
  using (public.is_staff() or public.is_kenya());
create policy cm_insert on public.caleb_mouvements for insert to authenticated
  with check (
    public.is_admin()
    or (public.is_staff() and type in ('NAOMIE','BENEF'))
    or (public.is_kenya() and type in ('NAOMIE','BENEF') and montant > 0
        and statut = 'ATTENTE' and montant_recu is null and confirme_par is null and transaction_id is null)
  );
create policy cm_update on public.caleb_mouvements for update to authenticated
  using (public.is_staff()) with check (public.is_staff());
create policy cm_delete on public.caleb_mouvements for delete to authenticated
  using (public.is_admin() or (public.is_staff() and type <> 'AJUST')
         or (public.is_kenya() and confirme_par is null and type in ('NAOMIE','BENEF') and statut = 'ATTENTE'));

-- ---------- Table access for signed-in users (row rules above decide what each one sees) ----------
grant select, insert, update, delete on public.profiles, public.paiements_agents, public.comptes, public.versements,
  public.transactions, public.ventes, public.mouvements, public.caleb_mouvements to authenticated;
revoke all on public.profiles, public.paiements_agents, public.comptes, public.versements,
  public.transactions, public.ventes, public.mouvements, public.caleb_mouvements from anon;

-- ---------- Admin tools ----------
create or replace function public.admin_confirm_user(target uuid)
returns void language plpgsql security definer set search_path = public, auth as $$
begin
  if not public.is_admin() then raise exception 'Réservé aux administrateurs'; end if;
  update auth.users set email_confirmed_at = coalesce(email_confirmed_at, now()) where id = target;
end $$;

create or replace function public.admin_set_password(target uuid, new_password text)
returns void language plpgsql security definer set search_path = public, auth, extensions as $$
begin
  if not public.is_admin() then raise exception 'Réservé aux administrateurs'; end if;
  if new_password is null or length(new_password) < 6 then
    raise exception 'Le mot de passe doit contenir au moins 6 caractères';
  end if;
  update auth.users
     set encrypted_password = extensions.crypt(new_password, extensions.gen_salt('bf')),
         email_confirmed_at = coalesce(email_confirmed_at, now()),
         updated_at = now()
   where id = target;
end $$;

-- ---------- Agent declares money sent to Bujumbura (fee split across ticked transactions) ----------
create or replace function public.agent_create_versement(
  p_montant numeric, p_moyen text, p_note text, p_tx uuid[],
  p_methode text default null, p_frais numeric default 0)
returns uuid language plpgsql security definer set search_path = public as $$
declare v_id uuid; me public.profiles; n int; share numeric;
begin
  select * into me from public.profiles where id = auth.uid() and statut = 'actif';
  if me.id is null or me.role not in ('AGENT','ADMIN') then raise exception 'Accès refusé'; end if;
  if p_montant is null or p_montant <= 0 then raise exception 'Montant invalide'; end if;
  if coalesce(p_frais,0) < 0 then raise exception 'Montant invalide'; end if;
  insert into public.versements (agent_id, agent_nom, montant_aed, moyen, note, methode_envoi, frais_envoi_aed)
  values (me.id, me.nom, p_montant, nullif(trim(coalesce(p_moyen, p_methode)),''), nullif(trim(p_note),''),
          nullif(trim(p_methode),''), coalesce(p_frais,0))
  returning id into v_id;
  update public.transactions set versement_id = v_id
   where id = any(coalesce(p_tx, '{}')) and agent_id = me.id and versement_id is null and statut <> 'ANNULEE';
  get diagnostics n = row_count;
  if n > 0 and coalesce(p_frais,0) > 0 then
    share := round(p_frais / n, 2);
    perform set_config('phavi.split_fee', 'on', true);
    update public.transactions
       set frais_envoi_aed = share, methode_envoi = coalesce(nullif(trim(p_methode),''), methode_envoi)
     where versement_id = v_id;
    update public.transactions
       set frais_envoi_aed = frais_envoi_aed + (p_frais - share * n)
     where id = (select id from public.transactions where versement_id = v_id order by created_at limit 1);
    perform set_config('phavi.split_fee', 'off', true);
  end if;
  return v_id;
end $$;

-- ---------- Admin pays an agent all unpaid earnings ----------
create or replace function public.admin_pay_agent(p_agent uuid, p_note text)
returns json language plpgsql security definer set search_path = public as $$
declare v_total numeric; v_n int; v_id uuid; a public.profiles; me public.profiles;
begin
  if not public.is_admin() then raise exception 'Réservé aux administrateurs'; end if;
  select * into a from public.profiles where id = p_agent;
  select * into me from public.profiles where id = auth.uid();
  select coalesce(sum((frais_aed - frais_envoi_aed) / 2), 0), count(*) into v_total, v_n
    from public.transactions where agent_id = p_agent and gain_paiement_id is null and statut <> 'ANNULEE';
  if v_n = 0 then raise exception 'Aucun gain à payer'; end if;
  insert into public.paiements_agents (agent_id, agent_nom, montant_aed, nb_transactions, paye_par, note)
  values (p_agent, a.nom, round(v_total, 2), v_n, me.nom, nullif(trim(p_note),''))
  returning id into v_id;
  update public.transactions set gain_paiement_id = v_id
   where agent_id = p_agent and gain_paiement_id is null and statut <> 'ANNULEE';
  return json_build_object('id', v_id, 'montant', round(v_total, 2), 'n', v_n);
end $$;

-- ---------- Kenya: the shilling buyer validates an M-Pesa send ----------
create or replace function public.kenya_confirm(p_id uuid, p_aed numeric, p_kes numeric, p_taux numeric)
returns void language plpgsql security definer set search_path = public as $$
declare v public.versements; me public.profiles; bif numeric;
begin
  select * into me from public.profiles where id = auth.uid() and statut = 'actif';
  if me.id is null or me.role not in ('KENYA','ADMIN') then raise exception 'Accès refusé'; end if;
  select * into v from public.versements where id = p_id for update;
  if v.id is null then raise exception 'Envoi introuvable'; end if;
  if coalesce(v.methode_envoi, v.moyen, '') not ilike 'M-Pesa%' then raise exception 'Cet envoi ne passe pas par le Kenya'; end if;
  if v.statut = 'RECU' and v.kenya_kes is null then raise exception 'Cet envoi a déjà été confirmé à Bujumbura'; end if;
  if coalesce(p_aed,0) <= 0 or coalesce(p_kes,0) <= 0 or coalesce(p_taux,0) <= 0 then raise exception 'Montant invalide'; end if;
  bif := round(p_kes * p_taux, 0);
  update public.versements
     set statut = 'RECU', kenya_aed = p_aed, kenya_kes = p_kes, kenya_taux = p_taux, kenya_bif = bif,
         kenya_par = me.nom, kenya_le = now(),
         recu_montant = p_kes, recu_devise = 'KES', confirme_par = me.nom, confirme_le = now()
   where id = p_id;
  delete from public.ventes where versement_id = p_id;
  insert into public.ventes (versement_id, devise, quantite, taux, mode_reception, frais_bif, note, saisi_par, date)
  values (p_id, 'KES', p_kes, p_taux, 'Kenya', 0, 'KES achetés au Kenya', me.nom, current_date);
end $$;

create or replace function public.kenya_unconfirm(p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Accès refusé'; end if;
  delete from public.ventes where versement_id = p_id;
  update public.versements
     set statut = 'ENVOYE', kenya_aed = null, kenya_kes = null, kenya_taux = null, kenya_bif = null,
         kenya_par = null, kenya_le = null, kenya_bif_recu = null,
         recu_montant = null, recu_devise = null, confirme_par = null, confirme_le = null
   where id = p_id and kenya_kes is not null;
end $$;

create or replace function public.tx_paid_by_caleb(p_tx uuid, p_note text default null)
returns void language plpgsql security definer set search_path = public as $$
declare t public.transactions; me public.profiles; kname text;
begin
  select * into me from public.profiles where id = auth.uid() and statut = 'actif';
  if me.id is null or me.role not in ('BUJA','ADMIN') then raise exception 'Accès refusé'; end if;
  select * into t from public.transactions where id = p_tx for update;
  if t.id is null then raise exception 'Transaction introuvable'; end if;
  if t.statut <> 'EN_ATTENTE' then raise exception 'Cette transaction n''est plus à payer'; end if;
  select nom into kname from public.profiles where role = 'KENYA' and statut = 'actif' order by created_at limit 1;
  update public.transactions set statut = 'PAYEE', valide_par = coalesce(kname, 'Kenya') || ' (Kenya)', valide_le = now() where id = p_tx;
  insert into public.caleb_mouvements (type, montant, beneficiaire, beneficiaire_tel, transaction_id, note, saisi_par, confirme_par, confirme_le)
  values ('BENEF', t.montant_bif, t.beneficiaire, t.beneficiaire_tel, t.id, nullif(trim(p_note),''), me.nom, me.nom, now());
end $$;

-- ---------- Reset of operations (admins), with a backup copy first ----------
create table public.backup_transactions (like public.transactions);
alter table public.backup_transactions add column sauvegarde_le timestamptz not null default now();
create table public.backup_versements (like public.versements);
alter table public.backup_versements add column sauvegarde_le timestamptz not null default now();
create table public.backup_paiements_agents (like public.paiements_agents);
alter table public.backup_paiements_agents add column sauvegarde_le timestamptz not null default now();
alter table public.backup_transactions enable row level security;
alter table public.backup_versements enable row level security;
alter table public.backup_paiements_agents enable row level security;

create or replace function public._reset_operations()
returns json language plpgsql security definer set search_path = public as $$
declare n_tx int; n_vs int; n_pa int;
begin
  insert into public.backup_transactions select t.*, now() from public.transactions t;
  get diagnostics n_tx = row_count;
  insert into public.backup_versements select v.*, now() from public.versements v;
  get diagnostics n_vs = row_count;
  insert into public.backup_paiements_agents select p.*, now() from public.paiements_agents p;
  get diagnostics n_pa = row_count;
  delete from public.caleb_mouvements;
  delete from public.transactions;
  delete from public.versements;
  delete from public.paiements_agents;
  return json_build_object('transactions', n_tx, 'versements', n_vs, 'paiements', n_pa);
end $$;

create or replace function public.admin_reset_operations(p_confirm text)
returns json language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Réservé aux administrateurs'; end if;
  if p_confirm is distinct from 'REINITIALISER' then raise exception 'Confirmation incorrecte'; end if;
  return public._reset_operations();
end $$;

-- ---------- Function access ----------
revoke execute on function public._reset_operations() from public, anon, authenticated;
do $$ declare f text; begin
  foreach f in array array[
    'public.admin_confirm_user(uuid)', 'public.admin_set_password(uuid, text)',
    'public.agent_create_versement(numeric, text, text, uuid[], text, numeric)', 'public.admin_pay_agent(uuid, text)',
    'public.kenya_confirm(uuid, numeric, numeric, numeric)', 'public.kenya_unconfirm(uuid)',
    'public.tx_paid_by_caleb(uuid, text)', 'public.admin_reset_operations(text)']
  loop
    execute format('revoke execute on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
end $$;

-- ---------- Applied afterwards: auto-confirmed sign-ups and super administrator ----------
-- (see migrations auto_confirm_signups and super_admin in the Supabase project)
