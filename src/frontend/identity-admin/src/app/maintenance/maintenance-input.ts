import { MaintenanceFailure, type Field, type Task } from './maintenance-api';

async function fileInput(file: File) {
  try {
    if (file.size > 16384) throw new MaintenanceFailure('file');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
    JSON.parse(text);
    return text;
  } catch {
    throw new MaintenanceFailure('file');
  }
}

async function input(field: Field, value: FormDataEntryValue | null) {
  if (value === null || value === '' || (value instanceof File && !value.name)) {
    if (!field.optional) throw new MaintenanceFailure('input');
    return '';
  }
  if (field.type === 'json' && value instanceof File) return fileInput(value);
  if (field.type === 'json' || typeof value !== 'string') throw new MaintenanceFailure('input');
  if (field.type === 'select' && !field.options.includes(value)) throw new MaintenanceFailure('input');
  return value;
}

export async function readFields(task: Task, data: FormData) {
  const fields: Record<string, string> = Object.create(null);
  for (const field of task.fields) {
    fields[field.name] = await input(field, data.get(field.name));
  }
  return fields;
}
