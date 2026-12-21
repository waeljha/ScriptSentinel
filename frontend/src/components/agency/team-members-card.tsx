"use client";

import React, { useCallback, useEffect, useState } from "react";
import { UserPlus, Users, UserX } from "lucide-react";
import {
  deactivateTeamMember,
  inviteTeamMember,
  listTeamMembers,
  updateTeamMember,
} from "@/lib/api";
import type { TeamInviteRole, UserProfile, UserRole } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";

const ROLE_LABELS: Record<UserRole, string> = {
  owner: "Propriétaire (owner)",
  member: "Membre (member)",
  viewer: "Lecteur (viewer)",
};

export function TeamMembersCard({
  apiKey,
}: {
  apiKey: string | null;
}): React.ReactElement {
  const [members, setMembers] = useState<UserProfile[]>([]);
  const [loading, setLoading] = useState(false);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<TeamInviteRole>("member");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const loadMembers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await listTeamMembers(apiKey);
      setMembers(data);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible de charger les membres de l'équipe."
      );
    } finally {
      setLoading(false);
    }
  }, [apiKey]);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  async function handleInvite(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setInfo(null);
    try {
      const res = await inviteTeamMember(
        {
          name: name.trim(),
          email: email.trim(),
          role,
        },
        apiKey
      );
      setName("");
      setEmail("");
      setInfo(
        res.magic_link_preview
          ? `Invitation créée pour ${res.member.email}. Lien dev : ${res.magic_link_preview}`
          : `Invitation envoyée par email à ${res.member.email} (lien magique valable 15 min).`
      );
      await loadMembers();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Impossible d'inviter ce collaborateur."
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRoleChange(
    member: UserProfile,
    nextRole: UserRole
  ): Promise<void> {
    setError(null);
    setInfo(null);
    try {
      await updateTeamMember(member.id, { role: nextRole }, apiKey);
      setInfo(`Rôle de ${member.name} mis à jour (${nextRole}).`);
      await loadMembers();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Échec de mise à jour du rôle."
      );
    }
  }

  async function handleDeactivate(member: UserProfile): Promise<void> {
    setError(null);
    setInfo(null);
    try {
      await deactivateTeamMember(member.id, apiKey);
      setInfo(`Accès de ${member.email} désactivé et sessions révoquées.`);
      await loadMembers();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Échec de désactivation du membre."
      );
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <Users className="h-4 w-4 text-[#83f0bd]" />
          Équipe &amp; rôles agence ({members.length})
        </CardTitle>
        <CardDescription>
          Invitez vos chefs de projet (<code>member</code>) ou clients en
          lecture seule (<code>viewer</code>) via un lien magique sécurisé.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <form
          onSubmit={handleInvite}
          className="grid gap-2.5 sm:grid-cols-[1fr_1fr_160px_auto]"
        >
          <div>
            <label
              htmlFor="team-invite-name"
              className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
            >
              Nom du collaborateur
            </label>
            <Input
              id="team-invite-name"
              placeholder="Camille Ops"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </div>
          <div>
            <label
              htmlFor="team-invite-email"
              className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
            >
              Email professionnel
            </label>
            <Input
              id="team-invite-email"
              type="email"
              placeholder="camille@agence.fr"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
          </div>
          <div>
            <label
              htmlFor="team-invite-role"
              className="mb-1 block text-xs font-semibold text-[#c9d8d0]"
            >
              Rôle
            </label>
            <select
              id="team-invite-role"
              value={role}
              onChange={(e) => setRole(e.target.value as TeamInviteRole)}
              className="h-10 w-full rounded-[11px] border border-[var(--line)] bg-[#0b1514] px-3 text-xs font-semibold text-[#eef5f1] focus:border-[#83f0bd]/45 focus:outline-none"
            >
              <option value="member">Membre</option>
              <option value="viewer">Lecteur</option>
            </select>
          </div>
          <div className="flex items-end">
            <Button
              type="submit"
              size="sm"
              variant="primary"
              disabled={submitting}
              className="h-10 w-full"
            >
              <UserPlus className="h-3.5 w-3.5" />
              {submitting ? "Envoi…" : "Inviter"}
            </Button>
          </div>
        </form>

        {error ? (
          <div
            role="alert"
            className="rounded-[12px] border border-[#fb8294]/30 bg-[#c2405c]/15 px-3 py-2 text-xs text-[#f8b2be]"
          >
            {error}
          </div>
        ) : null}

        {info ? (
          <div className="break-all rounded-[12px] border border-[#56d6a8]/30 bg-[#2fa67e]/15 px-3 py-2 text-xs text-[#b5f2db]">
            {info}
          </div>
        ) : null}

        {loading && members.length === 0 ? (
          <p className="text-xs text-[#9bb0a7]">Chargement de l&apos;équipe…</p>
        ) : members.length === 0 ? (
          <p className="text-xs text-[#9bb0a7]">
            Aucun membre supplémentaire enregistré pour cet espace.
          </p>
        ) : (
          <div className="space-y-2">
            {members.map((member) => (
              <div
                key={member.id}
                className="flex flex-col justify-between gap-2.5 rounded-[13px] border border-[var(--line)] bg-white/[0.02] px-3.5 py-2.5 sm:flex-row sm:items-center"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-[#eef5f1]">
                      {member.name}
                    </span>
                    <Badge tone={member.is_active ? "success" : "neutral"}>
                      {member.is_active ? ROLE_LABELS[member.role] : "Désactivé"}
                    </Badge>
                  </div>
                  <div className="truncate text-xs text-[#9bb0a7]">
                    {member.email}
                  </div>
                </div>
                {member.is_active ? (
                  <div className="flex shrink-0 items-center gap-2">
                    <select
                      aria-label={`Rôle pour ${member.name}`}
                      value={member.role}
                      onChange={(e) =>
                        void handleRoleChange(
                          member,
                          e.target.value as UserRole
                        )
                      }
                      className="h-8 rounded-[9px] border border-[var(--line)] bg-[#0b1514] px-2.5 text-xs font-semibold text-[#eef5f1] focus:border-[#83f0bd]/45 focus:outline-none"
                    >
                      <option value="owner">Owner</option>
                      <option value="member">Member</option>
                      <option value="viewer">Viewer</option>
                    </select>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void handleDeactivate(member)}
                      aria-label={`Désactiver ${member.name}`}
                    >
                      <UserX className="h-3.5 w-3.5" />
                      Révoquer
                    </Button>
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
