import { useMutation, useQueryClient } from '@tanstack/react-query';
import { apiPost } from './http';
import { queryKeys } from './queryKeys';
import { addTrust, deleteTrust, type AddTrustInput, type TrustItem } from './trust';
import {
  blockProcessNetwork,
  terminateProcess,
  unblockProcessNetwork,
} from './response';
import {
  deleteQuarantined,
  quarantineFile,
  restoreQuarantined,
  type QuarantineRecord,
} from './quarantine';
import type { StorageBackend, StorageBackendResponse } from '../types/api';

export function useTerminateProcessMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (pid: number) => terminateProcess(pid),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.processes.all() }),
  });
}

export function useBlockProcessNetworkMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ path, ruleName }: { path: string; ruleName: string }) =>
      blockProcessNetwork(path, ruleName),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.riskEvents.all() }),
  });
}

export function useUnblockProcessNetworkMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (ruleName: string) => unblockProcessNetwork(ruleName),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.riskEvents.all() }),
  });
}

export function useQuarantineFileMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ path, ruleId }: { path: string; ruleId?: string | null }) =>
      quarantineFile(path, ruleId),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.quarantine.all() }),
  });
}

export function useRestoreQuarantineMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (id: string): Promise<QuarantineRecord> => restoreQuarantined(id),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.quarantine.all() }),
  });
}

export function useDeleteQuarantineMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (id: string): Promise<QuarantineRecord> => deleteQuarantined(id),
    onSuccess: () => client.invalidateQueries({ queryKey: queryKeys.quarantine.all() }),
  });
}

export function useStorageBackendMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (backend: StorageBackend) =>
      apiPost<StorageBackendResponse>('/api/v1/settings/storage-backend', { backend }),
    onSuccess: async (response) => {
      client.setQueryData(queryKeys.settings.storageBackend(), response);
      await client.invalidateQueries({ queryKey: queryKeys.settings.storageBackend() });
    },
  });
}

export function useAddTrustMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (input: AddTrustInput): Promise<TrustItem> => addTrust(input),
    onSuccess: async () => {
      await Promise.all([
        client.invalidateQueries({ queryKey: queryKeys.settings.trustList() }),
        client.invalidateQueries({ queryKey: queryKeys.riskEvents.all() }),
      ]);
    },
  });
}

export function useDeleteTrustMutation() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => deleteTrust(id),
    onSuccess: async () => {
      await Promise.all([
        client.invalidateQueries({ queryKey: queryKeys.settings.trustList() }),
        client.invalidateQueries({ queryKey: queryKeys.riskEvents.all() }),
      ]);
    },
  });
}
