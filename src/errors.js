export class Fault extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'Fault';
    this.status = status;
    this.code = code;
  }
}

export function requireThat(condition, code, message, status = 400) {
  if (!condition) {
    throw new Fault(status, code, message);
  }
}

export function missing(entity) {
  return new Fault(404, 'not_found', `${entity} was not found`);
}
